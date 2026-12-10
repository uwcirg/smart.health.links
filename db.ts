import { base64url, fs, queryString, sqlite } from './deps.ts';
import { clientConnectionListener } from './routers/api.ts';
import * as types from './types.ts';
import { randomStringWithEntropy } from './util.ts';
import { encryptSecret, decryptSecret } from './secrets.ts';
import env from './config.ts';

const { DB } = sqlite;

const dir = env.DIR || '.';

let db = await initializeDb();

/**
 * Normalize a stored timestamp to ISO-8601 UTC. SQLite's DATETIME('now') yields
 * 'YYYY-MM-DD HH:MM:SS' (UTC, no marker), which JS would otherwise parse as local time.
 * Values already written via toISOString() pass through unchanged.
 */
function toIsoUtc(value: string): string;
function toIsoUtc(value: string | undefined | null): string | undefined;
function toIsoUtc(value: string | undefined | null): string | undefined {
  if (!value) return undefined;
  if (/(Z|[+-]\d{2}:?\d{2})$/i.test(value)) return value;
  return value.replace(' ', 'T') + 'Z';
}

export async function initializeDb() {
  try {
    await fs.ensureDir(dir + '/db');
    await Deno.stat(dir + '/db/vaxx.db');
    console.log('DB file already exists');
    if (Deno.env.get('TEST')) {
      // clear the db for testing
      const file = await Deno.open(dir + '/db/vaxx.db', { create: true, write: true, truncate: true });
      await file.close();
    }
  } catch (err) {
    if (err instanceof Deno.errors.NotFound) {
      console.log('Creating DB file');
      const file = await Deno.open(dir + '/db/vaxx.db', { create: true, write: true });
      await file.close();
    } else {
      throw err;
    }
  }
  const db = new DB(dir + '/db/vaxx.db');
  await runMigrations(db);
  return db;
}

async function runMigrations(db: InstanceType<typeof DB>) {
  db.execute(`
    CREATE TABLE IF NOT EXISTS schema_migrations(
      id TEXT PRIMARY KEY,
      applied_at DATETIME NOT NULL DEFAULT(DATETIME('now'))
    )
  `);

  const applied = new Set(
    db.queryEntries<{ id: string }>(`SELECT id FROM schema_migrations`).map((row: { id: string }) => row.id),
  );

  const migrationFiles: string[] = [];
  for await (const entry of Deno.readDir('./migrations')) {
    if (entry.isFile && entry.name.endsWith('.sql')) {
      migrationFiles.push(entry.name);
    }
  }
  migrationFiles.sort();

  for (const fileName of migrationFiles) {
    if (applied.has(fileName)) continue;
    console.log(`Applying migration ${fileName}`);
    const migration = await Deno.readTextFile(`./migrations/${fileName}`);
    db.transaction(() => {
      migration.split(/\n\n/).forEach((q: string) => {
        if (!q.trim()) return;
        try {
          db.execute(q);
        } catch (e) {
          if (!q.match('ok_to_fail')) throw e;
        }
      });
      db.query(`INSERT INTO schema_migrations (id) VALUES (?)`, [fileName]);
    });
  }
}

async function updateAccessToken(endpoint: types.HealthLinkEndpointContent) {
  let updatedEndpoint = endpoint;
  const accessTokenRequest = await fetch(endpoint.config.tokenEndpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: `Basic ${btoa(`${endpoint.config.clientId}:${endpoint.config.clientSecret}`)}`,
    },
    body: queryString.stringify({ grant_type: 'refresh_token', refresh_token: endpoint.config.refreshToken }),
  });
  const accessTokenResponse = await accessTokenRequest.json();
  
  updatedEndpoint.accessTokenResponse = accessTokenResponse;
  if (updatedEndpoint?.accessTokenResponse?.refresh_token) {
    updatedEndpoint.config.refreshToken = updatedEndpoint.accessTokenResponse.refresh_token;
    delete updatedEndpoint.accessTokenResponse.refresh_token;
  }
  const TOKEN_LIFETIME_SECONDS = 300;
  updatedEndpoint.refreshTime = new Date(new Date().getTime() + TOKEN_LIFETIME_SECONDS * 1000).toISOString();
  return updatedEndpoint;
}

function logEvent(shlink: string, eventType: types.ShlinkEventType, detail?: string) {
  db.query(
    `insert into shlink_event(shlink, event_type, detail) values (:shlink, :eventType, :detail)`,
    { shlink, eventType, detail: detail ?? null },
  );
}

/** Logs an 'expired' event the first time an SHL is read after its exp has
 * passed. There's no background sweep, so this is only as timely as the
 * next read of the shlink (manifest request, active check, dashboard, etc.) */
function recordExpirationIfPassed(shlink: string, exp?: number | null) {
  if (exp === undefined || exp === null) return;
  if (exp * 1000 >= Date.now()) return;
  db.query(
    `insert into shlink_event(shlink, event_type)
      select :shlink, 'expired'
      where not exists (
        select 1 from shlink_event where shlink=:shlink and event_type='expired'
      )`,
    { shlink },
  );
}

export const DbLinks = {
  /** Looks up the internal user id for an IdP `sub` claim, creating a new
   * proxy-id'd user row on first sight. `sub` is never used as a foreign key. */
  resolveUserId(sub: string): string {
    const existing = db.queryEntries<{ id: string }>(`SELECT id FROM user WHERE sub=?`, [sub]);
    if (existing.length > 0) {
      return existing[0].id;
    }
    const id = randomStringWithEntropy(32);
    db.query(`INSERT INTO user (id, sub) values (:id, :sub)`, { id, sub });
    return id;
  },
  async create(config: types.HealthLinkConfig, userId: string): Promise<types.HealthLinkFull> {
    const link = {
      config,
      id: randomStringWithEntropy(32),
      managementToken: randomStringWithEntropy(32),
      active: true,
    };
    db.query(
      `INSERT INTO shlink_access (id, management_token, active, config_exp, config_passcode)
      values (:id, :managementToken, :active, :exp, :passcode)`,
      {
        id: link.id,
        managementToken: link.managementToken,
        active: link.active,
        exp: link.config.exp,
        passcode: link.config.passcode !== undefined ? await encryptSecret(link.config.passcode) : undefined,
      },
    );

    db.query(
      `INSERT INTO user_shlink (user, shlink)
      values (:user, :shlink)`,
      {
        user: userId,
        shlink: link.id,
      },
    );

    const link_public = {
      id: link.id,
      manifestUrl: `${env.PUBLIC_URL}/api/shl/${link.id}`,
      key: randomStringWithEntropy(32),
      flag: 'P',
      label: config.label,
      version: 1
    }

    db.query(
      `INSERT INTO shlink_public (shlink, manifest_url, encryption_key, flag, label, version)
      values (:shlink, :manifestUrl, :encryptionKey, :flag, :label, :version)`,
      {
        shlink: link_public.id,
        manifestUrl: link_public.manifestUrl,
        encryptionKey: link_public.key,
        flag: link_public.flag,
        label: link_public.label,
        version: link_public.version
      },
    );

    logEvent(link.id, 'created');

    return {
      id: link_public.id as string,
      url: link_public.manifestUrl as string,
      key: link_public.key as string & { length: 43 },
      flag: link_public.flag as string,
      label: link_public.label as string,
      v: link_public.version as number,
      files: [],
      config: {
        exp: link.config.exp as number,
        passcode: link.config.passcode as string
      },
      managementToken: link.managementToken as string,
      active: link.active as boolean
    };
  },
  async getConfig(shlId: string) {
    let shl;
    const query = db.prepareQuery(`SELECT * from shlink_access where shlink=?`);
    try {
      shl = query.oneEntry([shlId]);
    } catch (e) {
      return undefined;
    } finally {
      query.finalize();
    }

    return {
      exp: shl.config_exp,
      passcode: shl.config_passcode ? await decryptSecret(shl.config_passcode as string) : shl.config_passcode,
      label: shl.label
    };
  },
  async updateConfig(shl: types.HealthLinkFull) {
    let pub: types.shlink_public;
    let access: types.shlink_access;
    const pubQuery = db.prepareQuery(`SELECT * from shlink_public where shlink=?`);
    const accessQuery = db.prepareQuery(`SELECT * from shlink_access where id=?`);
    try {
      pub = pubQuery.oneEntry([shl.id]);
      access = accessQuery.oneEntry([shl.id]);
    } catch (e) {
      return undefined;
    } finally {
      pubQuery.finalize();
      accessQuery.finalize();
    }

    let newFlag = pub.flag;
    if (!pub.flag?.includes('P')) {
      newFlag = pub.flag + 'P';
    }
    const oldPasscode = access.config_passcode ? await decryptSecret(access.config_passcode as string) : undefined;
    const passcodeChanged = shl.config.passcode !== oldPasscode;
    const expChanged = (shl.config.exp ?? undefined) !== (access.config_exp ?? undefined);
    const labelChanged = (shl.label ?? undefined) !== (pub.label ?? undefined);

    const encryptedPasscode = shl.config.passcode !== undefined ? await encryptSecret(shl.config.passcode) : undefined;
    db.transaction(() => {
      db.query(
        `UPDATE shlink_public set flag=:flag, label=:label where shlink=:id`,
        {
          id: shl.id,
          flag: newFlag ?? pub.flag,
          label: shl.label
        }
      );
      db.query(
        `UPDATE shlink_access set config_passcode=:passcode, config_exp=:exp where id=:id`,
        {
          id: shl.id,
          exp: shl.config.exp,
          passcode: encryptedPasscode
        }
      );
      // Passcode value itself is never logged.
      if (passcodeChanged) logEvent(shl.id, 'updated_passcode');
      if (expChanged) logEvent(shl.id, 'updated_expiration', shl.config.exp !== undefined ? String(shl.config.exp) : undefined);
      if (labelChanged) logEvent(shl.id, 'updated_label', shl.label);
    });
    return true;
  },
  deactivate(shl: types.HealthLink) {
    try {
      db.query(`UPDATE shlink_access set active=false where id=?`, [shl.id]);
      logEvent(shl.id, 'deactivated');
    } catch (e) {
      return false;
    }
    return shl.id;
  },
  reactivate(shl: types.HealthLink): boolean {
    db.query(`UPDATE shlink_access set active=true where id=?`, [shl.id]);
    logEvent(shl.id, 'reactivated');
    return true;
  },
  linkExists(linkId: string): boolean {
    return db.query(`SELECT * from shlink_access where id=? and active=1`, [linkId]).length > 0;
  },
  userExists(userId: string): boolean {
    return db.query(`SELECT * from user where id=?`, [userId]).length > 0;
  },
  managementTokenExists(managementToken: string): boolean {
    return db.query(`SELECT * from shlink_access where management_token=?`, [managementToken]).length > 0;
  },
  getManagementTokenUserInternal(managementToken: string): string | undefined {
    const query = db.prepareQuery(
      `SELECT user.sub
        FROM shlink_access
        JOIN user_shlink ON user_shlink.shlink=shlink_access.id
        JOIN user ON user.id=user_shlink.user
        WHERE management_token=?`
    );
    try {
      const result = query.oneEntry([managementToken]);
      return result.sub as string;
    } catch (e) {
      return undefined;
    } finally {
      query.finalize();
    }
  },
  async getShlInternal(linkId: string): Promise<types.HealthLink | undefined> {
    const query = db.prepareQuery(`SELECT * from shlink_access where id=?`);
    let linkRow;
    try {
      linkRow = query.oneEntry([linkId]);
    } catch (e) {
      return undefined;
    } finally {
      query.finalize();
    }
    recordExpirationIfPassed(linkRow.id as string, linkRow.config_exp as number | undefined);
    return {
      id: linkRow.id as string,
      active: Boolean(linkRow.active) as boolean,
      managementToken: linkRow.management_token as string,
      config: {
        exp: linkRow.config_exp as number,
        passcode: linkRow.config_passcode ? await decryptSecret(linkRow.config_passcode as string) : undefined,
      },
    };
  },
  async getUserShlInternal(linkId: string, userId: string): Promise<types.HealthLink | undefined> {
    const userQuery = db.prepareQuery(`
          SELECT * from user_shlink where shlink=? and user=?`);
    const linkQuery = db.prepareQuery(`SELECT * from shlink_access where id=?`);
    let linkRow;
    try {
      const userRow = userQuery.oneEntry([linkId, userId]); // throws if not found
      linkRow = linkQuery.oneEntry([linkId]);
    } catch (e) {
      return undefined;
    } finally {
      userQuery.finalize();
      linkQuery.finalize();
    }
    recordExpirationIfPassed(linkRow.id as string, linkRow.config_exp as number | undefined);
    return {
      id: linkRow.id as string,
      active: Boolean(linkRow.active) as boolean,
      managementToken: linkRow.management_token as string,
      config: {
        exp: linkRow.config_exp as number,
        passcode: linkRow.config_passcode ? await decryptSecret(linkRow.config_passcode as string) : undefined,
      },
    };
  },
  async getManagedShl(linkId: string, managementToken: string): Promise<types.HealthLink | undefined> {
    const query = db.prepareQuery(`SELECT * from shlink_access where id=? and management_token=?`);
    let linkRow;
    try {
      linkRow = query.oneEntry([linkId, managementToken]);
    } catch (e) {
      return undefined;
    } finally {
      query.finalize();
    }
    recordExpirationIfPassed(linkRow.id as string, linkRow.config_exp as number | undefined);
    return {
      id: linkRow.id as string,
      active: Boolean(linkRow.active) as boolean,
      managementToken: linkRow.management_token as string,
      config: {
        exp: linkRow.config_exp as number,
        passcode: linkRow.config_passcode ? await decryptSecret(linkRow.config_passcode as string) : undefined,
      },
    };
  },
  /** Returns the shl owner's IdP `sub` claim (not the internal user id), for audit logging. */
  getShlOwner(linkId: string): string | undefined {
    const query = db.prepareQuery(`
      SELECT user.sub as sub
      FROM user_shlink
      JOIN user ON user.id = user_shlink.user
      WHERE user_shlink.shlink=?`);
    try {
      const result = query.oneEntry([linkId]);
      return result.sub as string;
    } catch (e) {
      return undefined;
    } finally {
      query.finalize();
    }
  },
  async getUserShl(linkId: string, userId: string): Promise<types.HealthLinkFull | undefined> {
    const query = db.prepareQuery(`
          SELECT
            shlink_public.*,
            shlink_access.config_passcode,
            shlink_access.config_exp,
            shlink_access.management_token,
            shlink_access.active
          FROM user_shlink
          JOIN shlink_public on shlink_public.shlink=user_shlink.shlink
          JOIN shlink_access on shlink_access.id=user_shlink.shlink
          WHERE
            user_shlink.user=?
            and user_shlink.shlink=?
          `);
    let row: types.shlink_access & types.shlink_public;
    try {
      row = query.oneEntry([userId, linkId]) as types.shlink_access & types.shlink_public;
    } catch (e) {
      return undefined;
    } finally {
      query.finalize();
    }
    recordExpirationIfPassed(row.shlink as string, row.config_exp as number | undefined);
    return {
      id: row.shlink as string,
      url: row.manifest_url as string,
      exp: row.config_exp as number,
      key: row.encryption_key as string & { length: 43 },
      flag: row.flag as string,
      label: row.label as string,
      v: row.version as number,
      files: this.getSHLFileSummaries(row.id),
      config: {
        exp: row.config_exp as number,
        passcode: row.config_passcode ? await decryptSecret(row.config_passcode as string) : undefined,
      },
      managementToken: row.management_token as string,
      active: Boolean(row.active)
    };
  },
  async getUserShls(userId: string): Promise<Array<types.HealthLinkFull> | undefined> {
    const query = db.prepareQuery(`
        SELECT
          shlink_public.*,
          shlink_access.config_passcode,
          shlink_access.config_exp,
          shlink_access.management_token,
          shlink_access.active
        FROM user_shlink
        JOIN shlink_public on shlink_public.shlink=user_shlink.shlink
        JOIN shlink_access on shlink_access.id=user_shlink.shlink
        WHERE
          user_shlink.user=?
        `);
    let rows: Array<types.shlink_access & types.shlink_public>;
    try {
      rows = query.allEntries([userId]) as Array<types.shlink_access & types.shlink_public>;
    } finally {
      query.finalize();
    }
    for (const row of rows) {
      recordExpirationIfPassed(row.shlink as string, row.config_exp as number | undefined);
    }
    const userPubShls: Array<types.HealthLinkFull> = await Promise.all(
      rows.map(async (row) => ({
        id: row.shlink as string,
        url: row.manifest_url as string,
        exp: row.config_exp as number,
        key: row.encryption_key as string & { length: 43 },
        flag: row.flag as string,
        label: row.label as string,
        v: row.version as number,
        config: {
          exp: row.config_exp as number,
          passcode: row.config_passcode ? await decryptSecret(row.config_passcode as string) : undefined,
        },
        managementToken: row.management_token as string,
        active: Boolean(row.active)
      } as types.HealthLinkFull)),
    );
    for (const shl of userPubShls) {
      shl.files = this.getSHLFileSummaries(shl.id);
    }
    return userPubShls;
  },
  async addFile(linkId: string, file: types.HealthLinkFileContent): Promise<string | undefined> {
    const hash = await crypto.subtle.digest('SHA-256', file.content);
    const hashEncoded = base64url.encode(hash);
    try {
      db.transaction(() => {
        db.query(`insert or ignore into cas_item(hash, content) values(:hashEncoded, :content)`, {
          hashEncoded,
          content: file.content,
        });
    
        db.query(
          `insert into shlink_file(shlink, content_type, content_hash) values (:linkId, :contentType, :hashEncoded)`,
          {
            linkId,
            contentType: file.contentType,
            hashEncoded,
          },
        );

        logEvent(linkId, 'file_added', hashEncoded);
      });
    } catch (e) {
      console.error(JSON.stringify({
        severity: "error",
        occurred: new Date().toISOString(),
        entity: { detail: { action: "addFile", error: String(e) } }
      }));
      return undefined;
    }

    return hashEncoded;
  },
  async deleteFile(linkId: string, content: string) : Promise<boolean> {
    // Soft delete
    db.transaction(() => {
      db.query(
        `delete from shlink_file where shlink = :linkId and content_hash = :content`,
        {
          linkId,
          content,
        }
      );

      logEvent(linkId, 'file_deleted', content);
    });
    // Hard delete
    // db.query(`delete from cas_item where hash = :hashEncoded and content = :content`,
    // {
    //   hashEncoded,
    //   content: file.content,
    // });
    return true;
  },
  async deleteAllFiles(linkId: string) {

    db.query(
      `delete from shlink_file where shlink = :linkId`,
      {
        linkId
      }
    );

    return true;
  },
  async addEndpoint(linkId: string, endpoint: types.HealthLinkEndpointContent): Promise<string> {
    const id = randomStringWithEntropy(32);

    let updatedEndpoint = await updateAccessToken(endpoint);
    db.query(
      `insert into shlink_endpoint(
          id, shlink, endpoint_url,
          config_key, config_client_id, config_client_secret, config_token_endpoint, config_refresh_token, refresh_time,
          access_token_response)
        values (
          :id, :linkId, :endpointUrl, :key, :clientId, :clientSecret, :tokenEndpoint, :refreshToken, :refreshTime, :accessTokenResponse
        )`,
      {
        id,
        linkId,
        endpointUrl: updatedEndpoint.endpointUrl,
        key: updatedEndpoint.config.key,
        clientId: updatedEndpoint.config.clientId,
        clientSecret: updatedEndpoint.config.clientSecret,
        tokenEndpoint: updatedEndpoint.config.tokenEndpoint,
        refreshTime: updatedEndpoint.refreshTime,
        refreshToken: updatedEndpoint.config.refreshToken,
        accessTokenResponse: JSON.stringify(updatedEndpoint.accessTokenResponse),
      },
    );

    return id;
  },
  updateEndpoint(endpoint: types.HealthLinkEndpointContent): types.HealthLinkEndpointContent {
    db.query(`update shlink_endpoint set config_refresh_token=?, refresh_time=?, access_token_response=? where id=?`, [
      endpoint.config.refreshToken,
      endpoint.refreshTime,
      JSON.stringify(endpoint.accessTokenResponse),
      endpoint.id,
    ]);
    return endpoint;
  },
  getManifestEndpointIds(linkId: string): Array<string> {
    let endpointIds = db.queryEntries<{ id: string }>(`select id from shlink_endpoint where shlink=?`, [linkId]).map((r) => r.id);
    return endpointIds;
  },
  async getEndpointContent(linkId: string, endpointId: string): Promise<types.HealthLinkEndpointContent | undefined> {
    const query = db.prepareQuery<
      Array<unknown>,
      {
        id: string;
        endpoint_url: string;
        config_key: string;
        config_client_id: string;
        config_client_secret: string;
        config_token_endpoint: string;
        config_refresh_token: string;
        refresh_time: string;
        access_token_response: string;
      }
    >(
      `select
      id, endpoint_url,
      config_key, config_client_id, config_client_secret, config_token_endpoint, config_refresh_token,
      refresh_time, access_token_response
    from shlink_endpoint where shlink=? and id=?`,
    );
    try {
      const endpointRow = query.oneEntry([linkId, endpointId]);

      let endpoint: types.HealthLinkEndpointContent = {
        id: endpointRow.id,
        endpointUrl: endpointRow.endpoint_url,
        config: {
          key: endpointRow.config_key,
          clientId: endpointRow.config_client_id,
          clientSecret: endpointRow.config_client_secret,
          refreshToken: endpointRow.config_refresh_token,
          tokenEndpoint: endpointRow.config_token_endpoint,
        },
        refreshTime: toIsoUtc(endpointRow.refresh_time),
        accessTokenResponse: JSON.parse(endpointRow.access_token_response),
      };

      if (new Date(endpoint.refreshTime!).getTime() < new Date().getTime()) {
        endpoint = await updateAccessToken(endpoint);
        DbLinks.updateEndpoint(endpoint);
      }

      return endpoint;
    } catch (e) {
      return undefined;
    } finally {
      query.finalize();
    }
  },
  getAllFileContentForSHL(linkId: string, embeddedLengthMax: number = Infinity): Array<types.HealthLinkFileContent> {
    const shlinkFiles = db.queryEntries<types.shlink_file>(
      `select *
      from shlink_file
      where shlink=?`,
      [linkId],
    );
    return shlinkFiles.map((e) => (this.getFileContent(linkId, e.content_hash, embeddedLengthMax)));
  },
  getFileContent(shlId: string, contentHash: string, embeddedLengthMax: number = Infinity): types.HealthLinkFileContent {
    let embeddedLengthMaxClause = `(case when length(cas_item.content) <= ${embeddedLengthMax} then cas_item.content else NULL end)`;
    if (embeddedLengthMax === Infinity) {
      embeddedLengthMaxClause = "cas_item.content";
    }
    const fileRow = db.queryEntries<types.cas_item>(
      `select
      content_type,
      content_hash,
      ${embeddedLengthMaxClause} as content
      from shlink_file
      join cas_item on shlink_file.content_hash=cas_item.hash
      where shlink_file.shlink=:shlId and shlink_file.content_hash=:contentHash`,
      { shlId, contentHash },
    );

    return {
      content: fileRow[0].content,
      hash: contentHash,
      contentType: fileRow[0].content_type as types.SHLinkManifestEntry['contentType'],
    };
  },
  getSHLFileSummaries(shlId: string | undefined): types.FileSummary[] {
    const files = db.queryEntries(
      `select * from shlink_file where shlink=?`,
      [shlId],
    );
    if (!files.length) return [];
    return files.map((f) => ({
      label: f.label,
      added: toIsoUtc(f.added_time as string),
      contentType: f.content_type,
      contentHash: f.content_hash,
    } as types.FileSummary));
  },
  recordAccess(shlId: string, recipient: string, ipAddress: string, isOwner: boolean = false) {
    const q = db.prepareQuery(`insert into  shlink_access_log(shlink, recipient, ip_address, is_owner) values (?, ?, ?, ?)`);
    try {
      q.execute([shlId, recipient, ipAddress, isOwner ? 1 : 0]);
    } finally {
      q.finalize();
    }

    clientConnectionListener({
      shlId,
      recipient,
    });
  },
  getAccessLog(shlId: string, limit: number, viewer: types.AccessLogViewerFilter = 'all'): types.AccessLogEntry[] {
    const ownerClause = viewer === 'self' ? 'and is_owner=1' : viewer === 'other' ? 'and is_owner=0' : '';
    const entries = db.queryEntries<types.shlink_access_log>(
      `select recipient, access_time, ip_address, is_owner from shlink_access_log where shlink=? ${ownerClause} order by rowid desc limit ?`,
      [shlId, limit],
    );
    return entries.map((e: types.shlink_access_log) => ({
      recipient: e.recipient,
      accessTime: toIsoUtc(e.access_time),
      ipAddress: e.ip_address,
      isOwner: !!e.is_owner,
    } as types.AccessLogEntry));
  },
  /** Most recent lifecycle events for an SHL (newest first), for clients to display as history. */
  getRecentEvents(shlId: string, limit: number = 10): types.ShlinkEventSummary[] {
    const events = db.queryEntries<types.shlink_event>(
      `select event_type, event_time, detail
      from shlink_event
      where shlink=?
      order by event_time desc, rowid desc
      limit ?`,
      [shlId, limit],
    );
    return events.map((e: types.shlink_event) => ({
      eventType: e.event_type,
      time: toIsoUtc(e.event_time),
      detail: e.detail,
    } as types.EventLogEntry));
  },
  /**
   * Most recent access log entries and lifecycle events (newest first) across
   * all SHLs owned by a user, optionally narrowed to one SHL and/or one kind.
   * Owner views of their own SHLs are excluded unless includeOwnViews is set.
   */
  getUserActivity(userId: string, query: types.ActivityQuery): types.ActivityEntry[] {
    const { shlId, kind, includeOwnViews, limit } = query;
    const shlClause = shlId !== undefined ? 'and us.shlink=?' : '';
    const scopeParams = shlId !== undefined ? [userId, shlId] : [userId];

    const selects: string[] = [];
    const params: Array<string | number> = [];
    if (kind === undefined || kind === 'access') {
      selects.push(`
        select 'access' as kind, l.shlink as shlink, l.access_time as time, l.rowid as seq,
          l.recipient as recipient, l.ip_address as ip_address, l.is_owner as is_owner,
          null as event_type, null as detail
        from shlink_access_log l
        join user_shlink us on us.shlink=l.shlink
        where us.user=? ${shlClause} ${includeOwnViews ? '' : 'and l.is_owner=0'}`);
      params.push(...scopeParams);
    }
    if (kind === undefined || kind === 'event') {
      selects.push(`
        select 'event' as kind, e.shlink as shlink, e.event_time as time, e.rowid as seq,
          null as recipient, null as ip_address, null as is_owner,
          e.event_type as event_type, e.detail as detail
        from shlink_event e
        join user_shlink us on us.shlink=e.shlink
        where us.user=? ${shlClause}`);
      params.push(...scopeParams);
    }
    params.push(limit);

    // Both tables default their timestamps to DATETIME('now'); datetime() keeps the
    // cross-table sort correct even if an ISO-8601 value is ever stored instead.
    const rows = db.queryEntries<{
      [key: string]: unknown;
      kind: types.ActivityKind;
      shlink: string;
      time: string;
      recipient: string | null;
      ip_address: string | null;
      is_owner: number | null;
      event_type: types.ShlinkEventType | null;
      detail: string | null;
    }>(
      `select * from (${selects.join(' union all ')})
      order by datetime(time) desc, seq desc
      limit ?`,
      params,
    );

    return rows.map((r): types.ActivityEntry => r.kind === 'access'
      ? {
        kind: 'access',
        shlId: r.shlink,
        time: toIsoUtc(r.time),
        recipient: r.recipient ?? '',
        ipAddress: r.ip_address ?? undefined,
        isOwner: !!r.is_owner,
      }
      : {
        kind: 'event',
        shlId: r.shlink,
        time: toIsoUtc(r.time),
        eventType: r.event_type!,
        detail: r.detail ?? undefined,
      });
  },
};
