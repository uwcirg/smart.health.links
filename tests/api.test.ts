// deno-lint-ignore-file no-explicit-any
import env from '../config.ts';
import { jose, base64url } from '../deps.ts';
import * as types from '../types.ts';
import { randomStringWithEntropy } from '../util.ts';
import * as assertions from 'https://deno.land/std@0.133.0/testing/asserts.ts';

import app from '../server.ts';
await app;

const usershls: Record<string, types.HealthLinkFullFlat> = {};

async function initializeTest(userId: string, config: types.HealthLinkConfig = {}) {
  assertions.assertExists(userId);
  await createSHL(userId, config);
  await updateUserShls(userId);
  await addSHCFile(userId);
  await updateUserShls(userId);
}

async function createSHL(userId: string, config: types.HealthLinkConfig = {}) {
  // console.log('Public URL: ' + env.PUBLIC_URL);
  const shlResponse = await fetch(`${env.PUBLIC_URL}/api/shl`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
    },
    body: JSON.stringify({ userId, ...config })
  });
  const result = await shlResponse.text();
  // console.log('Created ', result);
  assertions.assertEquals(shlResponse.status, 200);
  assertions.assertEquals(result.indexOf('shlink:/'), 0);
  const decoded = base64url.decode(result.split('/')[1]);
  const asString = new TextDecoder('utf-8').decode(decoded);
  // console.log('New SHL: ' + asString);
  const newSHL = JSON.parse(asString);
  assertions.assertExists(newSHL.id);
  assertions.assertExists(newSHL.url);
  assertions.assertExists(newSHL.key);
  assertions.assertEquals(newSHL.flag, 'P');
  return newSHL as types.SHLDecoded;
}

async function updateUserShls(userId: string) {
  const shlsResponse = await fetch(`${env.PUBLIC_URL}/api/user`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
    },
    body: JSON.stringify({ userId: userId }),
  });
  assertions.assertEquals(shlsResponse.status, 200);

  const result = await shlsResponse.text();
  // console.log('User SHLs: ' + result);
  const shls = JSON.parse(result) as types.HealthLinkFullFlat[];
  if (shls.length > 0) {
    usershls[userId] = shls[0];
  }
  // console.log("User SHL: " + JSON.stringify(usershl));
}

function getUserSHL(userId: string) {
  const shl = usershls[userId];
  assertions.assertExists(shl);
  return shl;
}

async function addSHCFile(userId:string, shlid?:string) {
  const shl = getUserSHL(userId);

  const decrypt = randomStringWithEntropy(32);
  const key = jose.base64url.decode(decrypt);
  const plaintextFile = JSON.stringify({
    verifiableCredential: [
      'eyJ6aXAiOiJERUYiLCJhbGciOiJFUzI1NiIsImtpZCI6IjNLZmRnLVh3UC03Z1h5eXd0VWZVQUR3QnVtRE9QS01ReC1pRUxMMTFXOXMifQ.pZJLb9swEIT_SrC9ynrYSozq2PaQnBIgjx4KH2hqbbHgQ1hSbtxA_727jIMERZBLAB1EcvhxZsgnMDFCB0NKY-yqKo6oy-gUpQGVTUOpFfWxwkflRouxYvWEBAX47Q665qL9Wi_r1bItl-tVAQcN3ROk44jQ_Xpl_o_78jxYyIBRn9cZ5yZv_qpkgodNAZqwR5-MsrfT9jfqJLZ2g6EHpCiaDtqyLhuGyuy3yfcWRUMYw0Qa73IEOC0Up0igg7VME0IBfAAdOSeTJ2vvybLgZX9Xs-Bl8A74hq3yfulROXyGKGfsUQ6l8Ef4e3NALz1eW_4j2MycbGs4-g-VBLKsm_WibhZ1C_NcvGuj-djG1dveCohJpSnmnHLbCaX1g9LaePwe-kzQoTd-nx3HY0zoTo-H72Ww6zLQvpJKq2j6Sh8eGaDzTmjaC5g3cwHjKXu2s0NCL97eVseioPVEeUnC3hn3Gni1qM8ZOyLtAjkuRrwonQIJsjdxtEp6vP95dpkfydkN9kYlMpp72uRvnv8B.xMOa6WDbATD-kxUeCwPWFPOOy9vjERhr674vxlnganYP7LVgdLbyt4vyZzpimh-5Uxn-AZs5GuuXvbIq3wPyJg',
    ],
  });
  const encryptedFile = await new jose.CompactEncrypt(new TextEncoder().encode(plaintextFile))
    .setProtectedHeader({
      alg: 'dir',
      enc: 'A256GCM',
    })
    .encrypt(key);

  const shlFileResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/file`, {
    method: 'POST',
    headers: {
      'content-type': 'application/smart-health-card',
      authorization: `Bearer ${shl.managementToken}`,
    },
    body: encryptedFile,
  });

  assertions.assertEquals(shlFileResponse.status, 200);
}

async function addJSONFile(userId:string) {
  const shl = getUserSHL(userId);

  const shlFileResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/file`, {
    method: 'POST',
    headers: {
      'content-type': 'application/fhir+json',
      authorization: `Bearer ${shl.managementToken}`,
    },
    body: JSON.stringify({
      resourceType: 'Patient',
      name: 'John Doe',
    })
  });
  assertions.assertEquals(shlFileResponse.status, 200);
}

async function getManifest(id: string, body: types.HealthLinkManifestRequest) {
  const manifestResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${id}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
  });

  return manifestResponse;
}

async function getHistory(shlId: string, managementToken: string, limit?: number) {
  const url = new URL(`${env.PUBLIC_URL}/api/shl/${shlId}/history`);
  if (limit !== undefined) url.searchParams.set('limit', String(limit));
  return await fetch(url, {
    method: 'GET',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${managementToken}`,
    },
  });
}

async function getAccessLog(shlId: string, managementToken: string, limit?: number) {
  const url = new URL(`${env.PUBLIC_URL}/api/shl/${shlId}/access-log`);
  if (limit !== undefined) url.searchParams.set('limit', String(limit));
  return await fetch(url, {
    method: 'GET',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${managementToken}`,
    },
  });
}

async function getActivity(
  managementToken: string,
  params: { limit?: number; shlId?: string; kind?: string; includeOwnViews?: string } = {},
) {
  const url = new URL(`${env.PUBLIC_URL}/api/activity`);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) url.searchParams.set(key, String(value));
  }
  return await fetch(url, {
    method: 'GET',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${managementToken}`,
    },
  });
}

Deno.test({
  name: 'Create SHL',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    let newSHL: types.SHLDecoded;
    await t.step('Create a SHL', async function() {
      newSHL = await createSHL(userId, {});
    });
    await t.step('Get user shls', async function () {
      await updateUserShls(userId);
      const shl = usershls[userId];
      assertions.assertExists(shl);
      assertions.assert(shl.id === newSHL.id);
      assertions.assertExists(shl?.files);
    });

    await t.step('Add a SHC file to SHL', () => addSHCFile(userId));

    await t.step('Update user shls', async function () {
      await updateUserShls(userId);
      const shl: types.HealthLinkFullFlat = usershls[userId];
      assertions.assert(shl?.files.length === 1);
      assertions.assert(shl?.files[0].contentType === 'application/smart-health-card');
      assertions.assert(shl?.files[0].contentHash.length > 0);
      usershls[userId] = shl;
      // console.log("Updated user SHL: " + JSON.stringify(shl));
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  name: 'App supports e2e flow',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    await initializeTest(userId, { passcode: '1234' });
    let shl = usershls[userId];
    assertions.assertExists(shl);

    let sseRequest: Response;
    await t.step('Subscribe to SHL', async function () {
      const sseTicketRequest = await fetch(`${env.PUBLIC_URL}/api/subscribe`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify([
          {
            shlId: shl!.id,
            managementToken: shl!.managementToken,
          },
        ]),
      });
  
      const sseTicket = await sseTicketRequest.json();
      // console.log("SSE ticket endpoint: " + sseTicket.subscribe);
  
      sseRequest = await fetch(sseTicket.subscribe, {
        method: 'GET',
        headers: {
          authorization: `Bearer ${shl.managementToken}`,
          accept: 'text/event-stream',
        },
      });
    });

    let manifestJson: any;
    await t.step('Obtain manifest from SHL server', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: '1234', recipient: 'Test SHL Client' }
      );

      assertions.assertEquals(manifestResponse.status, 200);
      manifestJson = await manifestResponse.json();
      // console.log('Access Token Response');
      // console.log(JSON.stringify(tokenResponseJson, null, 2));
    });

    await t.step('Ensure event subscriptions announce a new manifest request', async function () {
      const sseReader = sseRequest.body?.getReader();
      const readEvent = await sseReader?.read().then(function readChunk(v) {
        const [eventType, eventBody] = new TextDecoder().decode(v.value).split(/\n/, 2);
        return { type: eventType.split(': ', 2)[1], body: JSON.parse(eventBody.split(': ', 2)[1]) };
      });
      assertions.assert(readEvent?.type === 'status');
      assertions.assert(readEvent?.body.id === shl.id && readEvent.body.active);
    });

    await t.step('Download SHC file using access token', async function () {
      assertions.assert(manifestJson.files[0].contentType === 'application/smart-health-card');
      console.log(manifestJson.files[0].location);
      const fileResponse = await fetch(manifestJson.files[0].location);
      const file = await fileResponse.text();
      assertions.assert(file.length > 2);
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  name: 'Manifest Interactions',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    let passcode = '1234';
    await initializeTest(userId, { passcode: passcode });
    const shl = getUserSHL(userId);

    await t.step('Get manifest', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: passcode, recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 200);
      const manifest = await manifestResponse.json();
      assertions.assertExists(manifest.files);
      assertions.assertExists(manifest.files[0].contentType);
      assertions.assertExists(manifest.files[0].location);
    });

    await t.step('Request manifest with wrong passcode', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: 'wrong', recipient: 'Test SHL Client' }
      );
      const manifestContent = await manifestResponse.json();
      assertions.assertEquals(manifestResponse.status, 401);
      assertions.assertExists((manifestContent).details.remainingAttempts);
      assertions.assert((manifestContent).details.remainingAttempts > 0);
    });
    await t.step('Request manifest with missing passcode', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 401);
    });
    await t.step('Request manifest with missing recipient', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        // @ts-ignore
        { passcode: passcode }
      );
      assertions.assertEquals(manifestResponse.status, 400);
    });
    await t.step('Request manifest for non-existent SHL id', async function () {
      const manifestResponse = await getManifest(
        'non-existent-shl-id',
        { passcode: passcode, recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 404);
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  name: 'Passcode Lockout',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    const passcode = 'correct-horse';
    const shl = await createSHL(userId, { passcode });

    await t.step('Wrong passcode attempts count down remaining attempts', async function () {
      for (let expectedRemaining = 4; expectedRemaining >= 1; expectedRemaining--) {
        const manifestResponse = await getManifest(
          shl.id,
          { passcode: 'wrong', recipient: 'attacker' }
        );
        const manifestContent = await manifestResponse.json();
        assertions.assertEquals(manifestResponse.status, 401);
        assertions.assertEquals(manifestContent.details.remainingAttempts, expectedRemaining);
      }
    });

    await t.step('5th wrong attempt locks out the (IP, SHL) pair instead of returning a plain 401', async function () {
      const manifestResponse = await getManifest(
        shl.id,
        { passcode: 'wrong', recipient: 'attacker' }
      );
      const manifestContent = await manifestResponse.json();
      assertions.assertEquals(manifestResponse.status, 403);
      assertions.assertExists(manifestContent.details.retryAfterSeconds);
      assertions.assertExists(manifestContent.details.lockedUntil);
      assertions.assertEquals(
        manifestResponse.headers.get('retry-after'),
        String(manifestContent.details.retryAfterSeconds),
      );
    });

    await t.step('Correct passcode is still denied while the lockout is active', async function () {
      const manifestResponse = await getManifest(
        shl.id,
        { passcode, recipient: 'attacker' }
      );
      assertions.assertEquals(manifestResponse.status, 403);
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  name: 'Configuration Interactions',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    const ogPasscode = '1234';
    const expiration = new Date().getTime() / 1000 + (60 * 60 * 24); // one day in the future
    const label = 'Test SHL';

    await initializeTest(userId, {
      passcode: ogPasscode,
      exp: expiration,
      label: label,
    });
    const shl = getUserSHL(userId);
    assertions.assertEquals(shl.passcode, ogPasscode);
    assertions.assertEquals(shl.exp, shl.exp);
    assertions.assertEquals(shl.label, label);

    await t.step('Change label', async function () {
      const putResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify({
          label: 'New Label',
        })
      });
      assertions.assertEquals(putResponse.status, 200);
    });
    await updateUserShls(userId);
    assertions.assertEquals(getUserSHL(userId).label, 'New Label');

    const newPasscode = '5678';
    await t.step('Change passcode', async function () {
      const putResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify({
          passcode: newPasscode,
        }),
      });
      assertions.assertEquals(putResponse.status, 200);
    });
    await t.step('Fetch manifest using old passcode', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: ogPasscode, recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 401);
    });
    await t.step('Fetch manifest using new passcode', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: newPasscode, recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 200);
    });

    await t.step('Expire SHL', async function () {
      const putResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify({
          exp: new Date().getTime() / 1000 - (10000), // a while ago
        }),
      });
      assertions.assertEquals(putResponse.status, 200);
    });
    await t.step('Fetch expired SHL manifest', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: newPasscode, recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 404);
    });

    await t.step('Update nonexistent SHL', async function () {
      const putResponse = await fetch(`${env.PUBLIC_URL}/api/shl/nonexistent-shl-id`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify({
          passcode: 'passcode',
        }),
      });
      assertions.assertEquals(putResponse.status, 404);
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  name: 'Active Status Interactions',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    await initializeTest(userId, { passcode: '1234' });
    const shl = getUserSHL(userId);
    
    await t.step('Check shl active status (active)', async function () {
      const activeResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/active`, {
        method: 'GET',
        headers: {
          'content-type': 'application/json',
        },
      });
      assertions.assertEquals(activeResponse.status, 200);
      assertions.assertEquals(await activeResponse.json(), true);
    });

    await t.step('Deactivate SHL', async function () {
      const deactivateResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}`, {
        method: 'DELETE',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
      });
      assertions.assertEquals(deactivateResponse.status, 200);
    });

    await t.step('Check shl active status (inactive)', async function () {
      const activeResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/active`, {
        method: 'GET',
        headers: {
          'content-type': 'application/json',
        },
      });
      assertions.assertEquals(activeResponse.status, 200);
      assertions.assertEquals(await activeResponse.json(), false);
    });

    await t.step('Request inactive SHL manifest', async function () {
      const manifestResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          passcode: '5678',
          recipient: 'Test SHL Client',
        }),
      });
      assertions.assertEquals(manifestResponse.status, 404);
    });

    await t.step('Re-activate SHL', async function () {
      const activateResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/reactivate`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
      });
      assertions.assertEquals(activateResponse.status, 200);
    });

    await t.step('Check shl active status (reactivated)', async function () {
      const activeResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/active`, {
        method: 'GET',
        headers: {
          'content-type': 'application/json',
        },
      });
      assertions.assertEquals(activeResponse.status, 200);
      assertions.assertEquals(await activeResponse.json(), true);
    });

    await t.step('Deactivate nonexistant SHL', async function () {
      const deactivateResponse = await fetch(`${env.PUBLIC_URL}/api/shl/nonexistent-shl-id`, {
        method: 'DELETE',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
      });
      assertions.assertEquals(deactivateResponse.status, 404);
    });
    await t.step('Re-activate nonexistant SHL', async function () {
      const activateResponse = await fetch(`${env.PUBLIC_URL}/api/shl/nonexistent-shl-id/reactivate`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
      });
      assertions.assertEquals(activateResponse.status, 401);
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  name: 'SHL File Interactions',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    await initializeTest(userId, { passcode: '1234' });
    let shl = getUserSHL(userId);
    let manifestJson: types.SHLinkManifest;

    await t.step('Get SHL manifest', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: '1234', recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 200);
      manifestJson = await manifestResponse.json();
      assertions.assertExists(manifestJson.files);
      assertions.assertEquals(manifestJson.files.length, 1);
      
      const file = manifestJson.files[0];
      assertions.assertExists(file.location);
      assertions.assertExists(file.contentType);
    });
    await t.step('Download SHC file using access token', async function () {
      assertions.assert(manifestJson.files[0].contentType === 'application/smart-health-card');
      const fileResponse = await fetch(manifestJson.files[0].location);
      const file = await fileResponse.text();
      assertions.assert(file.length > 2);
    });

    await t.step('Add JSON file to SHL', async function () {
      await addJSONFile(userId);
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: '1234', recipient: 'Test SHL Client' }
      );
      manifestJson = await manifestResponse.json();
      assertions.assertEquals(manifestJson.files.length, 2);
      await updateUserShls(userId);
      shl = getUserSHL(userId);
    });
    await t.step('Get SHL manifest (2 files)', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: '1234', recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 200);
      manifestJson = await manifestResponse.json();
      assertions.assertExists(manifestJson.files);
      assertions.assertEquals(manifestJson.files.length, 2);
      
      const file = manifestJson.files[1];
      assertions.assertExists(file.location);
      assertions.assertExists(file.contentType);
      assertions.assert(file.contentType === 'application/fhir+json');
    });
    await t.step('Download JSON file using access token', async function () {
      const fileResponse = await fetch(manifestJson.files[1].location);
      const file = await fileResponse.text();
      assertions.assert(file.length > 2);
    });

    await t.step('Delete JSON file from SHL', async function () {
      const deleteResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/file`, {
        method: 'DELETE',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: shl.files[1].contentHash,
      });
      assertions.assertEquals(deleteResponse.status, 200);
      await updateUserShls(userId);
      shl = getUserSHL(userId);
    });

    await t.step('Get SHL manifest (1 files)', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: '1234', recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 200);
      manifestJson = await manifestResponse.json();
      assertions.assertExists(manifestJson.files);
      assertions.assertEquals(manifestJson.files.length, 1);
      
      const file = manifestJson.files[0];
      assertions.assertExists(file.location);
      assertions.assertExists(file.contentType);
      assertions.assert(file.contentType === 'application/smart-health-card');
    });

    await t.step('Request SHL files witout ticket', async function () {
      const fileResponse = await fetch(manifestJson.files[0].location.replace(/ticket=.*/, ''));
      assertions.assertEquals(fileResponse.status, 401);
    });

    await t.step('Request SHL files with invalid ticket', async function () {
      let invalidTicketUrl = manifestJson.files[0].location.replace(/ticket=.*/, 'ticket=invalid-ticket');
      const fileResponse = await fetch(invalidTicketUrl);
      assertions.assertEquals(fileResponse.status, 401);
    });

    await t.step('Delete SHC file from SHL', async function () {
      const deleteResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/file`, {
        method: 'DELETE',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: shl.files[0].contentHash,
      });
      assertions.assertEquals(deleteResponse.status, 200);
      await updateUserShls(userId);
      shl = getUserSHL(userId);
    });

    await t.step('Get SHL manifest (no files)', async function () {
      const manifestResponse = await getManifest(
        shl!.id,
        { passcode: '1234', recipient: 'Test SHL Client' }
      );
      assertions.assertEquals(manifestResponse.status, 200);
      manifestJson = await manifestResponse.json();
      assertions.assertExists(manifestJson.files);
      assertions.assertEquals(manifestJson.files.length, 0);
    });

    await t.step('Add SHC file to nonexistent SHL', async function () {
      const shlFileResponse = await fetch(`${env.PUBLIC_URL}/api/shl/nonexistent-shl/file`, {
        method: 'POST',
        headers: {
          'content-type': 'application/fhir+json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify({
          resourceType: 'Patient',
          name: 'John Doe',
        })
      });
      assertions.assertEquals(shlFileResponse.status, 404);
    });
    await t.step('Add SHC file to nonexistent user SHL', async function () {
      const shlFileResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/file`, {
        method: 'POST',
        headers: {
          'content-type': 'application/fhir+json',
          authorization: `Bearer bad-token`,
        },
        body: JSON.stringify({
          resourceType: 'Patient',
          name: 'John Doe',
        })
      });
      assertions.assertEquals(shlFileResponse.status, 401);
    });

    await t.step('Delete nonexistent file from SHL', async function () {
      const deleteResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/file`, {
        method: 'DELETE',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: 'bad-hash',
      });
      assertions.assertEquals(deleteResponse.status, 200);
      await updateUserShls(userId);
      shl = getUserSHL(userId);
    });
    await t.step('Delete file from nonexistent SHL', async function () {
      const deleteResponse = await fetch(`${env.PUBLIC_URL}/api/shl/nonexistent-shl/file`, {
        method: 'DELETE',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: 'bad-hash',
      });
      assertions.assertEquals(deleteResponse.status, 404);
      await updateUserShls(userId);
      shl = getUserSHL(userId);
    });
    await t.step('Delete nonexistent file from SHL', async function () {
      const deleteResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/file`, {
        method: 'DELETE',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer bad-token`,
        },
        body: 'bad-hash',
      });
      assertions.assertEquals(deleteResponse.status, 401);
      await updateUserShls(userId);
      shl = getUserSHL(userId);
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
})

Deno.test({
  name: 'Access log endpoint',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    await initializeTest(userId, { passcode: '1234' });
    const shl = getUserSHL(userId);

    await t.step('Access log is empty before any manifest requests', async function () {
      const response = await getAccessLog(shl.id, shl.managementToken);
      assertions.assertEquals(response.status, 200);
      const log = await response.json();
      assertions.assertEquals(log.length, 0);
    });

    await t.step('Record manifest accesses', async function () {
      const first = await getManifest(shl!.id, { passcode: '1234', recipient: 'Recipient One' });
      assertions.assertEquals(first.status, 200);
      const second = await getManifest(shl!.id, { passcode: '1234', recipient: 'Recipient Two' });
      assertions.assertEquals(second.status, 200);
    });

    await t.step('Access log reflects accesses, most recent first', async function () {
      const response = await getAccessLog(shl.id, shl.managementToken);
      assertions.assertEquals(response.status, 200);
      const log: types.AccessLogEntry[] = await response.json();
      assertions.assertEquals(log.length, 2);
      assertions.assertEquals(log[0].recipient, 'Recipient Two');
      assertions.assertEquals(log[1].recipient, 'Recipient One');
      assertions.assertExists(log[0].accessTime);
      assertions.assertEquals(log[0].ipAddress, '127.0.0.1');
    });

    await t.step('Access log respects limit query param', async function () {
      const response = await getAccessLog(shl.id, shl.managementToken, 1);
      assertions.assertEquals(response.status, 200);
      const log: types.AccessLogEntry[] = await response.json();
      assertions.assertEquals(log.length, 1);
      assertions.assertEquals(log[0].recipient, 'Recipient Two');
    });

    await t.step('Access log with invalid token is unauthorized', async function () {
      const response = await getAccessLog(shl.id, 'bad-token');
      assertions.assertEquals(response.status, 401);
    });

    await t.step('Access log for SHL owned by another user is unauthorized', async function () {
      const otherUserId = randomStringWithEntropy(32);
      await initializeTest(otherUserId, { passcode: '1234' });
      const otherShl = getUserSHL(otherUserId);
      const response = await getAccessLog(shl.id, otherShl.managementToken);
      assertions.assertEquals(response.status, 401);
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  name: 'SHL History Interactions',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    const passcode = '1234';
    await initializeTest(userId, { passcode, label: 'History SHL' });
    const shl = getUserSHL(userId);

    await t.step('History includes creation and initial file add, newest first', async function () {
      const historyResponse = await getHistory(shl.id, shl.managementToken);
      assertions.assertEquals(historyResponse.status, 200);
      const history = await historyResponse.json() as types.ShlinkEventSummary[];
      assertions.assertEquals(history.length, 2);
      assertions.assertEquals(history[0].eventType, 'file_added');
      assertions.assertExists(history[0].detail);
      assertions.assertEquals(history[1].eventType, 'created');
      assertions.assertEquals(history[1].detail, null);
    });

    await t.step('Limit parameter caps the number of entries returned', async function () {
      const historyResponse = await getHistory(shl.id, shl.managementToken, 1);
      assertions.assertEquals(historyResponse.status, 200);
      const history = await historyResponse.json() as types.ShlinkEventSummary[];
      assertions.assertEquals(history.length, 1);
      assertions.assertEquals(history[0].eventType, 'file_added');
    });

    await t.step('Changing the label logs only updated_label', async function () {
      const putResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify({ label: 'New History Label' }),
      });
      assertions.assertEquals(putResponse.status, 200);

      const historyResponse = await getHistory(shl.id, shl.managementToken);
      const history = await historyResponse.json() as types.ShlinkEventSummary[];
      assertions.assertEquals(history[0].eventType, 'updated_label');
      assertions.assertEquals(history[0].detail, 'New History Label');
    });

    await t.step('Changing the passcode logs updated_passcode without leaking the value', async function () {
      const putResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify({ passcode: 'new-passcode' }),
      });
      assertions.assertEquals(putResponse.status, 200);

      const historyResponse = await getHistory(shl.id, shl.managementToken);
      const history = await historyResponse.json() as types.ShlinkEventSummary[];
      assertions.assertEquals(history[0].eventType, 'updated_passcode');
      assertions.assert(!history[0].detail);
      assertions.assert(JSON.stringify(history).indexOf('new-passcode') === -1);
    });

    await t.step('Deactivating and reactivating are both logged', async function () {
      const deactivateResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}`, {
        method: 'DELETE',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
      });
      assertions.assertEquals(deactivateResponse.status, 200);

      const reactivateResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/reactivate`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
      });
      assertions.assertEquals(reactivateResponse.status, 200);

      const historyResponse = await getHistory(shl.id, shl.managementToken);
      const history = await historyResponse.json() as types.ShlinkEventSummary[];
      assertions.assertEquals(history[0].eventType, 'reactivated');
      assertions.assertEquals(history[1].eventType, 'deactivated');
    });

    await t.step('History for nonexistent SHL is unauthorized', async function () {
      const historyResponse = await getHistory('nonexistent-shl-id', shl.managementToken);
      assertions.assertEquals(historyResponse.status, 401);
    });

    await t.step('History with bad management token is unauthorized', async function () {
      const historyResponse = await getHistory(shl.id, 'bad-token');
      assertions.assertEquals(historyResponse.status, 401);
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  name: 'Combined activity endpoint',
  async fn(t) {
    const userId = randomStringWithEntropy(32);
    await initializeTest(userId, { passcode: '1234' });
    const shl = getUserSHL(userId);
    const secondShl = await createSHL(userId, {});

    await t.step('Record accesses from others and from the owner', async function () {
      const other = await getManifest(shl.id, { passcode: '1234', recipient: 'Someone Else' });
      assertions.assertEquals(other.status, 200);
      const own = await fetch(`${env.PUBLIC_URL}/api/shl/${shl.id}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify({ passcode: '1234', recipient: 'The Owner' }),
      });
      assertions.assertEquals(own.status, 200);
    });

    await t.step('Default feed merges events and others\' accesses across all SHLs, newest first', async function () {
      const response = await getActivity(shl.managementToken);
      assertions.assertEquals(response.status, 200);
      const activity: types.ActivityEntry[] = await response.json();
      // shl: created, file_added, 1 non-owner access; secondShl: created
      assertions.assertEquals(activity.length, 4);
      assertions.assert(activity.some((a) => a.kind === 'event' && a.shlId === secondShl.id && a.eventType === 'created'));
      const accesses = activity.filter((a) => a.kind === 'access');
      assertions.assertEquals(accesses.length, 1);
      assertions.assert(accesses[0].kind === 'access' && accesses[0].recipient === 'Someone Else' && !accesses[0].isOwner);
      for (let i = 1; i < activity.length; i++) {
        assertions.assert(activity[i - 1].time >= activity[i].time);
      }
    });

    await t.step('includeOwnViews=true includes the owner\'s own views', async function () {
      const response = await getActivity(shl.managementToken, { kind: 'access', includeOwnViews: 'true' });
      assertions.assertEquals(response.status, 200);
      const activity: types.ActivityEntry[] = await response.json();
      assertions.assertEquals(activity.length, 2);
      assertions.assert(activity.some((a) => a.kind === 'access' && a.isOwner && a.recipient === 'The Owner'));
    });

    await t.step('kind=event returns only events', async function () {
      const response = await getActivity(shl.managementToken, { kind: 'event' });
      const activity: types.ActivityEntry[] = await response.json();
      assertions.assertEquals(activity.length, 3);
      assertions.assert(activity.every((a) => a.kind === 'event'));
    });

    await t.step('shlId limits the feed to one SHL', async function () {
      const response = await getActivity(shl.managementToken, { shlId: secondShl.id });
      assertions.assertEquals(response.status, 200);
      const activity: types.ActivityEntry[] = await response.json();
      assertions.assertEquals(activity.length, 1);
      assertions.assertEquals(activity[0].shlId, secondShl.id);
    });

    await t.step('limit caps the number of entries returned', async function () {
      const response = await getActivity(shl.managementToken, { limit: 2 });
      const activity: types.ActivityEntry[] = await response.json();
      assertions.assertEquals(activity.length, 2);
    });

    await t.step('Invalid kind or includeOwnViews is a bad request', async function () {
      assertions.assertEquals((await getActivity(shl.managementToken, { kind: 'bogus' })).status, 400);
      assertions.assertEquals((await getActivity(shl.managementToken, { includeOwnViews: 'yes' })).status, 400);
    });

    await t.step('shlId owned by another user is unauthorized', async function () {
      const otherUserId = randomStringWithEntropy(32);
      await initializeTest(otherUserId, {});
      const otherShl = getUserSHL(otherUserId);
      const response = await getActivity(shl.managementToken, { shlId: otherShl.id });
      assertions.assertEquals(response.status, 401);
      // and the other user's activity never appears in this user's feed
      const feed: types.ActivityEntry[] = await (await getActivity(shl.managementToken, { limit: 100 })).json();
      assertions.assert(feed.every((a) => a.shlId !== otherShl.id));
    });

    await t.step('Bad token is unauthorized', async function () {
      assertions.assertEquals((await getActivity('bad-token')).status, 401);
    });
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  name: 'Unauthorized user',
  async fn(t) {
    await updateUserShls('non-existent-user-id');
    assertions.assertEquals(Object.keys(usershls).includes('non-existent-user-id'), false);
  },
  sanitizeOps: false,
  sanitizeResources: false,
});

Deno.test({
  ignore: !Deno.env.get("TEST_SMART"),
  name: 'App supports SMART API Endpoints with Refresh',
  async fn(t) {
    const decrypt = randomStringWithEntropy(32);
    const key = jose.base64url.decode(decrypt);

    let shl: types.HealthLink;
    await t.step('Create a SHL', async function () {
      const shlResponse = await fetch(`${env.PUBLIC_URL}/api/shl`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          passcode: '1234',
        }),
      });

      assertions.assertEquals(shlResponse.status, 200);
      shl = (await shlResponse.json()) as types.HealthLink;
    });

    const accessConfig =  JSON.parse(await Deno.readTextFile("tests/smart-api-config.json"));

    const tokenResponse = { ...accessConfig.tokenResponse, referesh_token: undefined };
    const endpoint: types.HealthLinkEndpointContent = {
      config: {
        clientId: accessConfig.clientId,
        clientSecret: accessConfig.clientSecret,
        key: decrypt,
        refreshToken: accessConfig.tokenResponse.refresh_token,
        tokenEndpoint: accessConfig.tokenUri,
      },
      endpointUrl: accessConfig.serverUrl.replace(/\/$/, ''),
      accessTokenResponse: tokenResponse,
    };

    await t.step('Add endpoint to SHL', async function () {
      const shlFileResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}/endpoint`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${shl.managementToken}`,
        },
        body: JSON.stringify(endpoint),
      });

      assertions.assertEquals(shlFileResponse.status, 200);
      // console.log;
    });

    let manifestJson: types.SHLinkManifest;

    await t.step('Obtain manifest from SHL server', async function () {
      const manifestResponse = await fetch(`${env.PUBLIC_URL}/api/shl/${shl!.id}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          passcode: '1234',
          recipient: 'Test SHL Client',
        }),
      });

      assertions.assertEquals(manifestResponse.status, 200);
      manifestJson = await manifestResponse.json();

      // console.log('Manifest response');
      // console.log(JSON.stringify(manifestJson, null, 2));
      assertions.assert(manifestJson.files.length === 1, 'Expected one endpoint in manifest');
    });

    async function fetchEndpoint(){
      assertions.assert(manifestJson.files[0].contentType === 'application/smart-api-access');
      const fileResponse = await fetch(manifestJson.files[0].location);
      const file = await fileResponse.text();

      const decrypted = await jose.compactDecrypt(file, key);
      const decoded = JSON.parse(new TextDecoder().decode(decrypted.plaintext));
      assertions.assertExists(decoded.access_token)
    }

    await t.step('Download SHC endpoint once', fetchEndpoint );
    await t.step('Download SHC endpoint again', fetchEndpoint );
  },
  sanitizeOps: false,
  sanitizeResources: false,
});
