import env from '../config.ts';
import { jose, oak } from '../deps.ts';
import * as db from '../db.ts';
import * as types from '../types.ts';
import { randomStringWithEntropy, isEnvFlagEnabled } from '../util.ts';
import { createRateLimiter } from '../rateLimit.ts';
import { timingSafeEqual } from '../secrets.ts';

const fileSizeMax = env.FILE_SIZE_MAX ?? 1024 * 1024 * 10;

const jwks = env.JWKS_URL ? jose.createRemoteJWKSet(new URL(env.JWKS_URL)) : undefined;

type SubscriptionTicket = string;
type SubscriptionSet = string[];
const subscriptionTickets: Map<SubscriptionTicket, SubscriptionSet> = new Map();

const accessLogSubscriptions: Map<string, oak.ServerSentEventTarget[]> = new Map();
interface ClientConnectionMessage {
  shlId: string;
  recipient: string;
}
export const clientConnectionListener = (cxn: ClientConnectionMessage) => {
  (accessLogSubscriptions.get(cxn.shlId) || []).forEach((t, _i) => {
    t.dispatchEvent(new oak.ServerSentEvent('connection', cxn));
  });
};

interface ManifestAccessTicket {
  shlId: string;
}
const manifestAccessTickets: Map<string, ManifestAccessTicket> = new Map();

interface PasscodeFailure {
  ip: string;
  shlId: string;
  time: number;
}
const PASSCODE_FAILURE_LIMIT = 5;
const PASSCODE_FAILURE_WINDOW_MS = 15 * 60 * 1000;
const passcodeFailures: Map<string, PasscodeFailure> = new Map();

function recordPasscodeFailure(ip: string, shlId: string) {
  const key = randomStringWithEntropy(16, 'passcode-failure-');
  passcodeFailures.set(key, { ip, shlId, time: Date.now() });
  setTimeout(() => {
    passcodeFailures.delete(key);
  }, PASSCODE_FAILURE_WINDOW_MS);
}

function countPasscodeFailures(ip: string, shlId: string): number {
  let count = 0;
  for (const failure of passcodeFailures.values()) {
    if (failure.ip === ip && failure.shlId === shlId) {
      count++;
    }
  }
  return count;
}

function clearPasscodeFailures(ip: string, shlId: string) {
  for (const [key, failure] of passcodeFailures.entries()) {
    if (failure.ip === ip && failure.shlId === shlId) {
      passcodeFailures.delete(key);
    }
  }
}

type PasscodeLockoutState = "active" | "completed";
interface PasscodeLockout {
  level: number;
  state: PasscodeLockoutState;
  activeUntil: number; // epoch ms when the active (denying) period ends
}
// Progressive backoff: 1m, 5m, 15m, 1h, 3h, 8h (repeats at 8h once reached).
const PASSCODE_LOCKOUT_LEVELS_MS = [1, 5, 15, 60, 60 * 3, 60 * 8].map((minutes) => minutes * 60 * 1000);
const PASSCODE_LOCKOUT_GRACE_MS = 8 * 60 * 60 * 1000; // 8 hours

const passcodeLockouts: Map<string, PasscodeLockout> = new Map();

function passcodeLockoutKey(ip: string, shlId: string): string {
  return `${ip}|${shlId}`;
}

function getPasscodeLockout(ip: string, shlId: string): PasscodeLockout | undefined {
  return passcodeLockouts.get(passcodeLockoutKey(ip, shlId));
}

function clearPasscodeLockout(ip: string, shlId: string) {
  passcodeLockouts.delete(passcodeLockoutKey(ip, shlId));
}

// Starts (or escalates) a lockout for this ip/shl. Escalation continues from the
// level of any prior entry still on record (active, or completed but not yet
// cleaned up), so a repeat offender doesn't get a fresh 1-minute lockout just
// because their previous one had already finished counting down.
function triggerPasscodeLockout(ip: string, shlId: string): PasscodeLockout {
  const key = passcodeLockoutKey(ip, shlId);
  const previous = passcodeLockouts.get(key);
  const level = previous ? Math.min(previous.level + 1, PASSCODE_LOCKOUT_LEVELS_MS.length - 1) : 0;
  const durationMs = PASSCODE_LOCKOUT_LEVELS_MS[level];
  const lockout: PasscodeLockout = {
    level,
    state: "active",
    activeUntil: Date.now() + durationMs,
  };
  passcodeLockouts.set(key, lockout);
  setTimeout(() => {
    lockout.state = "completed";
    setTimeout(() => {
      // Only remove this entry if it hasn't since been replaced by an escalation.
      if (passcodeLockouts.get(key) === lockout) {
        passcodeLockouts.delete(key);
      }
    }, PASSCODE_LOCKOUT_GRACE_MS);
  }, durationMs);
  return lockout;
}

function applyLogFallbacks(logMessage: types.LogMessageSimple, defaults: Partial<types.LogMessage>) {
  if (logMessage.entity) {
    logMessage.entity.detail = {...(defaults.entity?.detail ?? {}), ...(logMessage.entity?.detail ?? {})}; 
  }
  logMessage.entity = {...defaults.entity, ...logMessage.entity};
  logMessage.source = {...defaults.source, ...logMessage.source};
  logMessage.agent = {...defaults.agent, ...logMessage.agent};
  return {...defaults, ...logMessage};
}

function redactConfig(config: types.HealthLinkConfig): Record<string, unknown> {
  const { passcode, ...rest } = config;
  return { ...rest, passcode: passcode ? '[REDACTED]' : undefined };
}

function log(context: oak.Context, msg: types.LogMessageSimple) {  
  let logMessage: types.LogMessage = {
    version: "3.0",
    severity: "info",
    action: msg.action,
    occurred: new Date().toISOString(),
    request_id: context.state.requestId,
    subject: context.state.auth?.sub,
    agent: {
      ip_address: context.request.ip,
      type: "user", // e.g. system, user
      who: context.state.auth?.sub,
      user_agent: context.request.headers.get('user-agent')
    },
    source: {
      observer: env.PUBLIC_URL, // system url
      type: "shl-server", // system/project name
      version: env.APP_VERSION_STRING, // system version
    },
    entity: {
      detail: {
        url: context.request.url.toString(),
        method: context.request.method,
      }
    }
  };

  logMessage = (msg ? applyLogFallbacks(msg, logMessage) : logMessage) as types.LogMessage;
  console.log(JSON.stringify(logMessage)); // for stdout reading
}

function handleError(context: oak.Context, content: types.LogMessageSimple, status: number, message: string, props?: { details: {[key: string]: unknown } }) {
  content.severity = "error";
  content.outcome = `${status} ${message}`;
  log(context, content);
  // Marks this failure as already audited so the top-level error handler
  // in server.ts doesn't log it again when it re-catches the thrown error.
  context.state.errorHandled = true;
  context.throw(status, message, props);
}

/**
 * Resolves the internal user id for the authenticated request.
 * `context.state.auth.sub` is the IdP subject claim for normal JWT/dev auth, or the 
 * matching user's sub claim for dev/test management token auth.
 */
function getAuthenticatedUserId(context: oak.Context): string {
  return db.DbLinks.resolveUserId(context.state.auth.sub);
}

function denyForLockout(context: oak.Context, content: types.LogMessageSimple, lockout: PasscodeLockout) {
  const retryAfterSeconds = Math.max(0, Math.ceil((lockout.activeUntil - Date.now()) / 1000));
  const lockedUntil = new Date(lockout.activeUntil).toISOString();
  context.response.headers.set('Retry-After', String(retryAfterSeconds));
  content.entity!.detail!.lockoutLevel = String(lockout.level);
  content.entity!.detail!.lockedUntil = lockedUntil;
  handleError(context, content, 403, "Too many incorrect passcode attempts. Try again later.", {
    details: { retryAfterSeconds, lockedUntil },
  });
}

export const router = new oak.Router();

/**
 * Per-IP rate limiting for state-changing requests, applied ahead of auth
 * so it also covers unauthenticated/invalid-token attempts (e.g. /authcheck).
 */
router.use(createRateLimiter({
  windowMs: env.RATE_LIMIT_WINDOW_MS,
  max: env.RATE_LIMIT_MAX_REQUESTS,
  methods: ['POST'],
}));

/**
 * Open endpoints for SHL and content access
 */
/** Request SHL manifest */
router.post('/shl/:shlId', async (context) => {
  const logMessage: types.LogMessageSimple = {
    action: "create",
    subject: db.DbLinks.getShlOwner(context.params.shlId),
    entity: { detail: {
      action: `Manifest request for shl '${context.params.shlId}'`,
      shl: context.params.shlId
    }}
  };
  const config: types.HealthLinkManifestRequest = await context.request.body({ type: 'json' }).value;
  const embeddedLengthMax = Math.min(env.EMBEDDED_LENGTH_MAX, config.embeddedLengthMax !== undefined ? config.embeddedLengthMax : Infinity);
  if (!config.recipient) {
    handleError(context, logMessage, 400, "Missing recipient in request body");
    return;
  }
  logMessage.entity!.detail!.recipient = config.recipient;

  let shl: types.HealthLink | undefined = await db.DbLinks.getShlInternal(context.params.shlId);
  if (shl === undefined || !shl?.active) {
    handleError(context, logMessage, 404, "SHL does not exist or has been deactivated.");
    return;
  }
  if (shl.config.exp && new Date(shl.config.exp * 1000).getTime() < new Date().getTime()) {
    handleError(context, logMessage, 404, "SHL is expired");
    return;
  }
  if (shl.config.passcode) {
    const ip = context.request.ip;
    const lockout = getPasscodeLockout(ip, shl.id);
    if (lockout && lockout.state === "active") {
      denyForLockout(context, logMessage, lockout);
      return;
    }
    if (!("passcode" in config) || config.passcode === "" || config.passcode === undefined) {
      const failureCount = countPasscodeFailures(ip, shl.id);
      handleError(context, logMessage, 401, "Passcode required", {
        details: {
          remainingAttempts: PASSCODE_FAILURE_LIMIT - failureCount
        }
      });
      return;
    }

    if (!timingSafeEqual(shl.config.passcode, config.passcode ?? '')) {
      recordPasscodeFailure(ip, shl.id);
      const failureCount = countPasscodeFailures(ip, shl.id);
      if (failureCount >= PASSCODE_FAILURE_LIMIT) {
        clearPasscodeFailures(ip, shl.id);
        const newLockout = triggerPasscodeLockout(ip, shl.id);
        denyForLockout(context, logMessage, newLockout);
        return;
      }
      const remainingAttempts = PASSCODE_FAILURE_LIMIT - failureCount;
      logMessage.entity!.detail!.remainingAttempts = String(remainingAttempts);
      handleError(context, logMessage, 401, "Incorrect passcode", {details: { remainingAttempts }});
      return;
    }
    // If here, successfully matched passcode
    clearPasscodeFailures(ip, shl.id);
    clearPasscodeLockout(ip, shl.id);
  }

  const ticket = randomStringWithEntropy(32);
  manifestAccessTickets.set(ticket, {
    shlId: shl.id,
  });
  setTimeout(() => {
    manifestAccessTickets.delete(ticket);
  }, 60000);
  const viewerSub = await getOptionalAuthSub(context);
  const ownerSub = viewerSub ? db.DbLinks.getShlOwner(shl.id) : undefined;
  const isOwner = viewerSub !== undefined && viewerSub === ownerSub;
  logMessage.entity!.detail!.isOwner = String(isOwner);
  db.DbLinks.recordAccess(shl.id, config.recipient, context.request.ip, isOwner);

  context.response.headers.set('expires', new Date().toUTCString());
  context.response.headers.set('content-type', 'application/json');
  context.response.body = {
    files: db.DbLinks.getAllFileContentForSHL(shl.id, embeddedLengthMax)
      .map((f, _i) => ({
        contentType: f.contentType,
        // embedded: f.content?.length ? new TextDecoder().decode(f.content) : undefined,
        location: `${env.PUBLIC_URL}/api/shl/${shl?.id}/file/${f.hash}?ticket=${ticket}`,
      }))
      .concat(
        db.DbLinks.getManifestEndpointIds(shl.id).map((eid) => ({
          contentType: 'application/smart-api-access',
          // embedded: undefined,
          location: `${env.PUBLIC_URL}/api/shl/${shl?.id}/endpoint/${eid}?ticket=${ticket}`,
        })),
      ) as types.SHLinkManifestEntry[],
  };
  log(context, { ...logMessage, outcome: "200 OK" });
  return;
});
/** Request SHL file from manifest */
router.get('/shl/:shlId/file/:fileHash', (context) => {
  const logMessage: types.LogMessageSimple = {
    action: "read",
    entity: { detail: {
      action: `Get file '${context.params.fileHash}' for shl '${context.params.shlId}'`,
      shl: context.params.shlId,
      file: context.params.fileHash
    } }
  };
  const ticket = manifestAccessTickets.get(context.request.url.searchParams.get('ticket')!);
  if (!ticket || ticket.shlId !== context.params.shlId) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }

  const file = db.DbLinks.getFileContent(context.params.shlId, context.params.fileHash);
  context.response.headers.set('content-type', 'application/jose');
  context.response.body = file.content;
  log(context, { ...logMessage, outcome: "200 OK" });
  return;
});
/** Request SHL endpoint from manifest */
router.get('/shl/:shlId/endpoint/:endpointId', async (context) => {
  const logMessage: types.LogMessageSimple = {
    action: "read",
    entity: { detail: {
      action: `Get endpoint '${context.params.endpoinId}' for shl '${context.params.shlId}'`,
      shl: context.params.shlId,
      file: context.params.endpointId
    } }
  };
  const ticket = manifestAccessTickets.get(context.request.url.searchParams.get('ticket')!);
  if (!ticket || ticket.shlId !== context.params.shlId) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }

  const endpoint = await db.DbLinks.getEndpointContent(context.params.shlId, context.params.endpointId);
  if (!endpoint) {
    handleError(context, logMessage, 404, "Endpoint not found.");
    return;
  }
  context.response.headers.set('content-type', 'application/jose');
  const payload = JSON.stringify({
    aud: endpoint.endpointUrl,
    ...endpoint.accessTokenResponse,
  });
  const encrypted = await new jose.CompactEncrypt(new TextEncoder().encode(payload))
    .setProtectedHeader({
      alg: 'dir',
      enc: 'A256GCM',
    })
    .encrypt(jose.base64url.decode(endpoint.config.key));
  context.response.body = encrypted;
  log(context, { ...logMessage, outcome: "200 OK" });
  return;
});
/** Check if SHL is active */
router.get('/shl/:shlId/active', async (context) => {
  const logMessage: types.LogMessageSimple = {
    action: "read",
    entity: { detail: {
      action: `Read active status for shl '${context.params.shlId}'`,
      shl: context.params.shlId,
    }}
  };
  const shl = await db.DbLinks.getShlInternal(context.params.shlId);
  if (!shl) {
    handleError(context, logMessage, 404, "SHL does not exist or has been deactivated.");
    return;
  }
  const isActive = (shl && shl.active);
  logMessage.entity!.detail!.active = String(isActive);
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.body = isActive;
  context.response.headers.set('content-type', 'application/json');
  return;
});
/** [Deprecated] Demo iis proxy endpoint for HIMSS 2024 */
// router.post('/iis', async(context) => {
//   const content = await context.request.body({ type: 'json' }).value;
//   const response = await fetch('http://35.160.125.146:8039/fhir/Patient/', {
//     method: 'POST',
//     headers: content.headers,
//     body: JSON.stringify(content)
//   });
//   if (!response.ok) {
//     throw new Error('Unable to fetch IIS immunization data');
//   }
//   const body = await response.json();
//   context.response.body = body;
//   return;
// });

/**
 * Middleware for JWT validation in front of below routes if necessary
 */
router.use(authMiddleware);

/**
 * Endpoints behind JWT validation middleware when enabled
*/
/** Accept a client-submitted log entry. Requires authentication to prevent audit-log injection. */
router.post('/log', async (context: oak.Context) => {
  const userId = context.state.auth?.sub;
  const content: types.LogMessageSimple = await context.request.body({ type: 'json' }).value;
  const logMessage: types.LogMessageSimple = {
    action: "create",
    subject: userId,
    entity: { detail: {
      action: "Post log message",
    }}
  };
  if (!content.action) {
    handleError(context, logMessage, 400, "Missing action in request body");
    return;
  }

  let defaults: Partial<types.LogMessage> = {
    subject: userId,
    agent: { who: userId },
    source: {
      type: "external-client"
    }
  };
  const contentWithFallbacks = applyLogFallbacks(content, defaults);
  log(context, contentWithFallbacks);
  context.response.status = 200;
  return;
});
/**
 * TODO: Change to GET after committing to jwt auth
 * Current body required: { userId: string }
*/
/** Simple auth check endpoint to open auth middleware check to external services */
router.post('/authcheck', async (context: oak.Context) => {
  const userId = context.state.auth.sub;
  const logMessage: types.LogMessageSimple = {
    action: "read",
    subject: userId,
    entity: { detail: {
      action: `Auth check for user '${userId}'`,
    }}
  };
  if (!userId) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.headers.set('Content-Type', 'application/json');
  context.response.status = 200;
  context.response.body = { authorized: true };
  return;
});
/** Get SHLs for user */
router.post('/user', async (context: oak.Context) => {
  const userId = getAuthenticatedUserId(context);
  const logMessage: types.LogMessageSimple = {
    action: "read",
    subject: userId,
    agent: { who: userId },
    entity: { detail: {
      action: `List shls for user '${userId}'`,
    }}
  };
  const shls = (await db.DbLinks.getUserShls(userId))!;
  if (!shls) {
    logMessage.entity!.detail!.result = "No SHLinks for user";
    log(context, { ...logMessage, outcome: "200 OK" });
    context.response.body = [];
    return;
  }
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.body = shls.map((shl) => {
    let shlink = createShlString(shl);
    let fullShl = prepareShlForReturn(shl);
    fullShl.shlink = shlink;
    return fullShl;
  });
  return;
});
/** Create SHL */
router.post('/shl', async (context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const config: types.HealthLinkConfig = await context.request.body({ type: 'json' }).value;
  const logMessage: types.LogMessageSimple = {
    action: "create",
    subject: sub,
    agent: { who: sub },
    entity: { detail: {
      action: `Create shl`,
      config: JSON.stringify(redactConfig(config)),
    }}
  };
  let newLink: types.HealthLinkFull | undefined = undefined;
  try {
    newLink = await db.DbLinks.create(config, userId);
  } catch (e) {
    handleError(context, logMessage, 500, "Failed to create SHL");
    return;
  }
  logMessage.entity!.detail!.shl = newLink.id;
  log(context, { ...logMessage, outcome: "200 OK" });
  const shlinkBare = createShlString(newLink);
  context.response.headers.set('content-type', 'text/plain; charset=utf-8');
  context.response.body = shlinkBare;
  return;
});
/** Update SHL */
router.put('/shl/:shlId', async (context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const config: types.HealthLinkConfig = await context.request.body({ type: 'json' }).value;
  const logMessage: types.LogMessageSimple = {
    action: "update",
    subject: db.DbLinks.getShlOwner(context.params.shlId),
    agent: {
      who: sub
    },
    entity: { detail: {
      action: `Update config for shl '${context.params.shlId}'`,
      config: JSON.stringify(redactConfig(config)),
    }}
  };
  if (!db.DbLinks.linkExists(context.params.shlId)) {
    handleError(context, logMessage, 404, "SHL does not exist or has been deactivated.");
    return;
  }
  const shl = (await db.DbLinks.getUserShl(context.params.shlId, userId))!;
  if (!shl) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }
  shl.config.exp = config.exp ?? shl.config.exp;
  shl.config.passcode = config.passcode ?? shl.config.passcode;
  shl.label = config.label ?? shl.label;
  const updated = db.DbLinks.updateConfig(shl);
  if (!updated) {
    handleError(context, logMessage, 500, "Failed to update SHL");
    return;
  }
  const updatedShl = (await db.DbLinks.getUserShl(context.params.shlId, userId))!;
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.headers.set('content-type', 'application/json');
  context.response.body = prepareShlForReturn(updatedShl);
  return;
});
/** Deactivate SHL */
router.delete('/shl/:shlId', async (context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const logMessage: types.LogMessageSimple = {
    action: "delete",
    subject: db.DbLinks.getShlOwner(context.params.shlId),
    agent: {
      who: sub
    },
    entity: { detail: {
      action: `Delete shl '${context.params.shlId}'`,
      shl: context.params.shlId,
    }}
  };
  if (!db.DbLinks.linkExists(context.params.shlId)) {
    handleError(context, logMessage, 404, "SHL does not exist or has been deactivated.");
    return;
  }
  try {
    const shl = (await db.DbLinks.getUserShlInternal(context.params.shlId, userId))!;
    if (!shl) {
      handleError(context, logMessage, 401, "Unauthorized");
      return;
    }
    const deactivated = db.DbLinks.deactivate(shl);
    if (!deactivated) {
      handleError(context, logMessage, 500, "Failed to deactivate SHL");
      return;
    }
    const updatedShlList = (await db.DbLinks.getUserShls(userId))!;
    context.response.headers.set('content-type', 'application/json');
    context.response.body = updatedShlList.map((shl) => {
      let shlink = createShlString(shl);
      let fullShl = prepareShlForReturn(shl);
      fullShl.shlink = shlink;
      return fullShl;
    });
    log(context, { ...logMessage, outcome: "200 OK" });
  } catch {
    handleError(context, logMessage, 404, "SHL does not exist or has been deactivated.");
    return;
  }
  return;
});
/** Reactivate SHL */
router.put('/shl/:shlId/reactivate', async (context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const logMessage: types.LogMessageSimple = {
    action: "update",
    subject: db.DbLinks.getShlOwner(context.params.shlId),
    agent: {
      who: sub
    },
    entity: { detail: {
      shl: context.params.shlId,
      action: `Reactivate shl '${context.params.shlId}'`
    } }
  };
  const shl = (await db.DbLinks.getUserShlInternal(context.params.shlId, userId))!;
  if (!shl) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }
  const success = db.DbLinks.reactivate(shl)!;
  logMessage.entity!.detail!.success = String(success);
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.headers.set('content-type', 'application/json');
  context.response.body = success;
  return;
});
/** Add file to SHL */
router.post('/shl/:shlId/file', async (context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const newFileBody = await context.request.body({
    type: 'bytes',
    limit: fileSizeMax
  });
  const logMessage: types.LogMessageSimple = {
    action: "create",
    subject: db.DbLinks.getShlOwner(context.params.shlId),
    agent: {
      who: sub
    },
    entity: { detail: {
      action: `Add file to shl '${context.params.shlId}'`,
      shl: context.params.shlId,
    }}
  };

  if (!db.DbLinks.linkExists(context.params.shlId)) {
    handleError(context, logMessage, 404, "SHL does not exist or has been deactivated.");
    return;
  }
  const shl = (await db.DbLinks.getUserShlInternal(context.params.shlId, userId))!;
  if (!shl) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }

  let contentLength = context.request.headers.get('content-length');
  if (contentLength === null) {
    handleError(context, logMessage, 400, "Missing content length");
    return;
  }
  if (Number(contentLength) > fileSizeMax) {
    handleError(context, logMessage, 413, "File size limit exceeded", {details: { limit: fileSizeMax }});
    return;
  }

  const newFile: types.HealthLinkFileContent = {
    contentType: context.request.headers.get('content-type')!,
    content: await newFileBody.value,
  };

  const added = await db.DbLinks.addFile(shl.id, newFile);
  if (!added) {
    handleError(context, logMessage, 500, "Failed to add file");
    return;
  }
  logMessage.entity!.detail!.file = added;
  log(context, { ...logMessage, outcome: "200 OK" });
  const updatedShl = (await db.DbLinks.getUserShl(shl.id, userId))!;
  context.response.headers.set('content-type', 'application/json');
  context.response.body = prepareShlForReturn(updatedShl);
  return;
});
/** Delete file from SHL */
router.delete('/shl/:shlId/file', async (context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const currentFileHash = await context.request.body({type: 'text'}).value;
  const logMessage: types.LogMessageSimple = {
    action: "delete",
    subject: db.DbLinks.getShlOwner(context.params.shlId),
    agent: {
      who: sub
    },
    entity: { detail: {
      action: `Delete file from shl '${context.params.shlId}'`,
      shl: context.params.shlId,
      file: currentFileHash
    }}
  };
  if (!db.DbLinks.linkExists(context.params.shlId)) {
    handleError(context, logMessage, 404, "SHL does not exist or has been deactivated.");
    return;
  }
  const shl = (await db.DbLinks.getUserShlInternal(context.params.shlId, userId))!;
  if (!shl) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }

  const deleted = db.DbLinks.deleteFile(shl.id, currentFileHash);
  if (!db.DbLinks.linkExists(context.params.shlId)) {
    handleError(context, logMessage, 500, "Failed to delete file");
    return;
  }
  const updatedShl = (await db.DbLinks.getUserShl(shl.id, userId))!;
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.headers.set('content-type', 'application/json');
  context.response.body = prepareShlForReturn(updatedShl);
  return;
});
/** Add endpoint to SHL */
router.post('/shl/:shlId/endpoint', async (context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const config: types.HealthLinkEndpointContent = await context.request.body({ type: 'json' }).value;
  const logMessage: types.LogMessageSimple = {
    action: "create",
    subject: db.DbLinks.getShlOwner(context.params.shlId),
    agent: {
      who: sub
    },
    entity: { detail: {
      action: `Add endpoint to shl '${context.params.shlId}'`,
      shl: context.params.shlId,
    }}
  };

  if (!db.DbLinks.linkExists(context.params.shlId)) {
    handleError(context, logMessage, 404, "SHL does not exist or has been deactivated.");
    return;
  }
  const shl = (await db.DbLinks.getUserShlInternal(context.params.shlId, userId))!;
  if (!shl) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }

  const added = await db.DbLinks.addEndpoint(shl.id, config);
  logMessage.entity!.detail!.endpoint = added;
  log(context, { ...logMessage, outcome: "200 OK" });
  const updatedShl = (await db.DbLinks.getUserShl(context.params.shlId, userId))!;
  context.response.headers.set('content-type', 'application/json');
  context.response.body = prepareShlForReturn(updatedShl);
  return;
});
/** Get the most recent access history entries for an SHL */
router.get('/shl/:shlId/access-log', async (context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const limitParam = Number(context.request.url.searchParams.get('limit'));
  const limit = Number.isInteger(limitParam) && limitParam > 0 ? Math.min(limitParam, 100) : 10;
  const viewer = context.request.url.searchParams.get('viewer') ?? 'all';
  const logMessage: types.LogMessageSimple = {
    action: "read",
    subject: db.DbLinks.getShlOwner(context.params.shlId),
    agent: {
      who: sub
    },
    entity: {
      detail: {
        action: `Read access log for shl '${context.params.shlId}', limit ${limit}, viewer ${viewer}`,
        shl: context.params.shlId,
      }
    }
  };
  if (!types.ACCESS_LOG_VIEWER_FILTERS.includes(viewer as types.AccessLogViewerFilter)) {
    handleError(context, logMessage, 400, `Invalid viewer filter; expected one of: ${types.ACCESS_LOG_VIEWER_FILTERS.join(', ')}`);
    return;
  }
  const shl = (await db.DbLinks.getUserShlInternal(context.params.shlId, userId))!;
  if (!shl) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }
  const accessLog = db.DbLinks.getAccessLog(shl.id, limit, viewer as types.AccessLogViewerFilter);
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.headers.set('content-type', 'application/json');
  context.response.body = accessLog;
  return;
});
/** Get recent history events for SHL */
router.get('/shl/:shlId/history', async (context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const limitParam = Number(context.request.url.searchParams.get('limit'));
  const limit = Number.isInteger(limitParam) && limitParam > 0 ? Math.min(limitParam, 100) : 10;
  const logMessage: types.LogMessageSimple = {
    action: "read",
    subject: db.DbLinks.getShlOwner(context.params.shlId),
    agent: {
      who: sub
    },
    entity: { detail: {
      action: `Get history for shl '${context.params.shlId}', limit ${limit}`,
      shl: context.params.shlId,
    }}
  };
  const shl = (await db.DbLinks.getUserShlInternal(context.params.shlId, userId))!;
  if (!shl) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }
  const history = db.DbLinks.getRecentEvents(shl.id, limit);
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.headers.set('content-type', 'application/json');
  context.response.body = history;
  return;
});
/**
 * Get the most recent activity (access log entries and history events, combined
 * and newest first) across all of the user's SHLs.
 * Query params:
 *   limit           - max entries to return (default 10, max 100)
 *   shlId           - restrict to a single SHL the user owns
 *   kind            - 'access' or 'event' to restrict to one source (default: both)
 *   includeOwnViews - 'true' to include the owner's own views (default: false)
 */
router.get('/activity', async (context: oak.Context) => {
  const sub = context.state.auth.sub;
  const userId = getAuthenticatedUserId(context);
  const params = context.request.url.searchParams;
  const limitParam = Number(params.get('limit'));
  const limit = Number.isInteger(limitParam) && limitParam > 0 ? Math.min(limitParam, 100) : 10;
  const shlId = params.get('shlId') ?? undefined;
  const kind = params.get('kind') ?? undefined;
  const includeOwnViewsParam = params.get('includeOwnViews') ?? 'false';
  const logMessage: types.LogMessageSimple = {
    action: "read",
    subject: userId,
    agent: {
      who: sub
    },
    entity: { detail: {
      action: `Get activity for user '${userId}', limit ${limit}, shl ${shlId ?? 'all'}, kind ${kind ?? 'all'}, includeOwnViews ${includeOwnViewsParam}`,
      ...(shlId ? { shl: shlId } : {}),
    }}
  };
  if (kind !== undefined && !types.ACTIVITY_KINDS.includes(kind as types.ActivityKind)) {
    handleError(context, logMessage, 400, `Invalid kind; expected one of: ${types.ACTIVITY_KINDS.join(', ')}`);
    return;
  }
  if (includeOwnViewsParam !== 'true' && includeOwnViewsParam !== 'false') {
    handleError(context, logMessage, 400, "Invalid includeOwnViews; expected 'true' or 'false'");
    return;
  }
  if (shlId !== undefined) {
    const shl = await db.DbLinks.getUserShlInternal(shlId, userId);
    if (!shl) {
      handleError(context, logMessage, 401, "Unauthorized");
      return;
    }
  }
  const activity = db.DbLinks.getUserActivity(userId, {
    shlId,
    kind: kind as types.ActivityKind | undefined,
    includeOwnViews: includeOwnViewsParam === 'true',
    limit,
  });
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.headers.set('content-type', 'application/json');
  context.response.body = activity;
  return;
});
/** Subscribe to SHLs related to their management tokens */
router.post('/subscribe', async (context) => {
  const sub = context.state.auth.sub;
  const logMessage: types.LogMessageSimple = {
    action: "create",
    subject: sub,
    agent: {
      who: sub
    },
    entity: { detail: {
      action: `Subscribe to shl`,
      shl: context.request.url.toString()
    }}
  };
  const shlSet: { shlId: string; managementToken: string }[] = await context.request.body({ type: 'json' }).value;
  const managedLinks = (await Promise.all(shlSet.map((req) => db.DbLinks.getManagedShl(req.shlId, req.managementToken)))).filter((l) => l !== undefined);
  if (managedLinks.length === 0) {
    handleError(context, logMessage, 401, "Unauthorized");
    return;
  }

  const ticket = randomStringWithEntropy(32, 'subscription-ticket-');
  subscriptionTickets.set(
    ticket,
    managedLinks.map((l) => l?.id ?? '' ),
  );
  setTimeout(() => {
    subscriptionTickets.delete(ticket);
  }, 10000);
  log(context, { ...logMessage, outcome: "200 OK" });
  context.response.body = { subscribe: `${env.PUBLIC_URL}/api/subscribe/${ticket}` };
  context.response.status = 200;
  return;
});
/** Get subscribed SHLs for a ticket */
router.get('/subscribe/:ticket', async (context) => {
  const validForSet = subscriptionTickets.get(context.params.ticket);
  const logMessage: types.LogMessageSimple = {
    action: "read",
    entity: { detail: {
      action: `Access subscription`,
      shl: context.request.url.toString()
    }}
  };
  if (!validForSet) {
    handleError(context, logMessage, 401, "Invalid ticket for SSE subscription");
    return;
  }
  log(context, { ...logMessage, outcome: "200 OK" });

  const target = context.sendEvents();
  for (const shl of validForSet) {
    if (!accessLogSubscriptions.has(shl)) {
      accessLogSubscriptions.set(shl, []);
    }
    accessLogSubscriptions.get(shl)!.push(target);
    target.dispatchEvent(new oak.ServerSentEvent('status', await db.DbLinks.getShlInternal(shl)));
  }

  const keepaliveInterval = setInterval(() => {
    target.dispatchEvent(new oak.ServerSentEvent('keepalive', JSON.stringify({ shlCount: validForSet.length })));
  }, 15000);

  target.addEventListener('close', () => {
    clearInterval(keepaliveInterval);
    for (const shl of validForSet) {
      const idx = accessLogSubscriptions.get(shl)!.indexOf(target);
      accessLogSubscriptions.get(shl)!.splice(idx, 1);
    }
  });
  context.response.status = 200;
  return;
});

/*
router.post('/register', (context) => {
})
/*
  files: DbLinks.fileNames(client.shlink).map(
          (f, _i) => ({contentType: f.contentType, location: `${env.PUBLIC_URL}/api/shl/${client.shlink}/file/${f}`}),
  ),

*/

/** Verify a bearer JWT against the configured JWKS; throws if invalid or if no JWKS is configured */
async function verifyJwt(tokenValue: string): Promise<jose.JWTPayload> {
  if (!jwks) {
    throw new Error("No JWKS configured");
  }
  const { payload } = await jose.jwtVerify(tokenValue, jwks, {
    algorithms: ['RS256'],
    audience: ['account'],
    ...(env.JWT_ISSUER ? { issuer: env.JWT_ISSUER } : {}),
  });
  return payload;
}

/**
 * Best-effort authentication for open endpoints: returns the token's sub claim if the
 * request carries a valid Authorization header, otherwise undefined. Never throws or
 * rejects the request.
 */
async function getOptionalAuthSub(context: oak.Context): Promise<string | undefined> {
  try {
    const tokenValue = context.request.headers.get('Authorization')?.split(' ')[1];
    if (!tokenValue) {
      return undefined;
    }
    // Same test/development management token adapter as authMiddleware
    if (isEnvFlagEnabled(Deno.env.get('TEST')) || isEnvFlagEnabled(Deno.env.get('DEV'))) {
      if (db.DbLinks.managementTokenExists(tokenValue)) {
        const mtUser = db.DbLinks.getManagementTokenUserInternal(tokenValue);
        if (mtUser) {
          return mtUser;
        }
      }
    }
    return (await verifyJwt(tokenValue)).sub;
  } catch (_e) {
    return undefined;
  }
}

/** JWT validation middleware */
async function authMiddleware(context: oak.Context, next: () => Promise<unknown>) {
  const logMessage: types.LogMessageSimple = {
    action: "login",
    entity: { detail: {
      action: `Verify request credentials`,
    }}
  };

  // Adapter to allow requests with user id in body
  // Test/development only
  if (isEnvFlagEnabled(Deno.env.get('TEST')) || isEnvFlagEnabled(Deno.env.get('DEV'))) {
    try {
      const content = await context.request.body({ type: 'json' }).value;
      if (content.userId) {
        console.log("Using user id from body: " + content.userId);
        context.state.auth = { sub: content.userId };
        return next();
      }
      console.log("No user id in body");
      throw Error("No body");
    } catch (e) {
      console.log("No body, skipping userId check");
    }
  }

  const token = context.request.headers.get('Authorization');
  if (!token) {
    handleError(context, logMessage, 401, "Missing token in request header");
    return;
  }

  const tokenValue = token.split(' ')[1];
  if (!tokenValue) {
    handleError(context, logMessage, 401, "Missing token in request header");
    return;
  }

  // Adapter to allow requests with management token auth header
  // Test/development only
  if (isEnvFlagEnabled(Deno.env.get('TEST')) || isEnvFlagEnabled(Deno.env.get('DEV'))) {
    if (db.DbLinks.managementTokenExists(tokenValue)) {
      console.log("Trying management token");
      let mtUser = db.DbLinks.getManagementTokenUserInternal(tokenValue);
      if (mtUser) {
        // mtUser is the user sub claim; it will be resolved to an internal id as one.
        context.state.auth = { sub: mtUser };
        console.log("User from management token: " + mtUser);
        return next();
      }
    } 
  }
  
  try {
    const payload = await verifyJwt(tokenValue);
    context.state.auth = payload;

    const subject = payload.sub;
    log(context, {
      ...logMessage,
      subject,
      agent: { who: subject },
      outcome: "200 OK",
    });

    return next();

  } catch (error) {
    handleError(context, logMessage, 401, "Invalid token");
    return;
  }
}

type SHLDecodedKey = Extract<keyof types.HealthLinkFull, keyof types.SHLDecoded>;

function createShlString(shl: types.HealthLinkFull): string {
  const encodedPayload: string = jose.base64url.encode(JSON.stringify(prepareMinimalShlForReturn(shl)));
  const shlinkBare = `shlink:/${encodedPayload}`; // returns encoded payload per spec/IHE testing
  return shlinkBare;
}

function prepareMinimalShlForReturn(shl: types.HealthLinkFull): types.SHLDecoded {
  let preparedSHL = prepareShlForReturn(shl);
  const keys: SHLDecodedKey[] = [
    "id",
    "url",
    "key",
    "exp",
    "flag",
    "label",
    "v"
  ];
  const subset: types.SHLDecoded = Object.fromEntries(
    keys.map((key) => [key, preparedSHL[key]])
  ) as Pick<types.HealthLinkFull, SHLDecodedKey>; // We know the result is of this type, not the generic fromEntries return type of Record<string, unknown>.
  return subset;
}

function prepareShlForReturn(shl: types.HealthLinkFull): types.HealthLinkFullFlat {
  let full: types.HealthLinkFull = {
    ...shl,
    ...shl.config,
  };
  let {config, ...flat} = full;
  return flat as types.HealthLinkFullFlat;
}

export const shlApiRouter = router;
