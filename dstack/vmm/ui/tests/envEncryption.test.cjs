// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');
const { webcrypto } = require('node:crypto');
const { CipherSuite, Aes256Gcm, HkdfSha256 } = require('@hpke/core');
const { DhkemX25519HkdfSha256 } = require('@hpke/dhkem-x25519');
const { XWing } = require('@hpke/hybridkem-x-wing');
const { allowedEnvsOf, encryptEnvPayload, replaceEnvs, sealedEnvVersionOf, specEntries } = require('../build/ts/lib/envEncryption.js');
const { RpcError } = require('../build/ts/lib/vmmRpcClient.js');
const { vmm } = require('../build/ts/proto/vmm_rpc.js');
const { prpc } = require('../build/ts/proto/prpc.js');

const suite = new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
const xwingSuite = new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
const appId = new Uint8Array(20).fill(0x11);
const envs = [{ key: 'GREETING', value: 'Hello 世界' }];
const missing = 'Service not found: GetSealedEnvPubKey';

async function recipient() {
  const pair = await suite.kem.generateKeyPair();
  const public_key = new Uint8Array(await suite.kem.serializePublicKey(pair.publicKey));
  const xwingPair = await xwingSuite.kem.generateKeyPair();
  const xwing_public_key = new Uint8Array(await xwingSuite.kem.serializePublicKey(xwingPair.publicKey));
  return {
    pair,
    xwingPair,
    response: {
      public_key, root_epoch: 7, timestamp: 123, signature: new Uint8Array(65),
      xwing_public_key, xwing_signature: new Uint8Array(65),
    },
  };
}

async function open(pair, bytes, epoch, version = 1) {
  const envelope = JSON.parse(new TextDecoder().decode(bytes));
  assert.equal(envelope.version, version);
  const pt = await (version === 2 ? xwingSuite : suite).open({
    recipientKey: pair.privateKey,
    enc: Buffer.from(envelope.enc, 'base64'),
    info: new TextEncoder().encode(`dstack-sealed-env-v${version}:${epoch ?? envelope.root_epoch}:${envelope.app_epoch}`),
  }, Buffer.from(envelope.ciphertext, 'base64'));
  return JSON.parse(new TextDecoder().decode(pt));
}

const noLegacy = async () => { throw new Error('unexpected legacy fallback'); };

test('seals JSON bytes with HPKE, binds epoch, and rejects tampering', async () => {
  const { pair, response } = await recipient();
  for (const epoch of [0, 7, 0xffffffff]) {
    const payload = await encryptEnvPayload({
      getSealedEnvPubKey: async (request) => {
        assert.deepEqual(request, { app_id: appId });
        return { ...response, root_epoch: epoch };
      },
      getAppEnvEncryptPubKey: noLegacy,
    }, envs, appId, noLegacy, 1);
    assert.deepEqual(Object.keys(payload), ['sealed_env']);
    assert.deepEqual(await open(pair, payload.sealed_env), { env: envs });
    await assert.rejects(open(pair, payload.sealed_env, epoch === 0 ? 1 : 0));
    const modified = JSON.parse(new TextDecoder().decode(payload.sealed_env));
    const ct = Buffer.from(modified.ciphertext, 'base64');
    ct[0] ^= 1;
    modified.ciphertext = ct.toString('base64');
    await assert.rejects(open(pair, new TextEncoder().encode(JSON.stringify(modified))));
  }
});

test('requests the key of a pinned app epoch and refuses another', async () => {
  const { pair, response } = await recipient();
  const client = (appEpoch) => ({
    getSealedEnvPubKey: async (request) => {
      assert.deepEqual(request, { app_id: appId, app_epoch: 2 });
      return { ...response, app_epoch: appEpoch };
    },
    getAppEnvEncryptPubKey: noLegacy,
  });
  const payload = await encryptEnvPayload(client(2), envs, appId, noLegacy, 1, 2);
  assert.equal(JSON.parse(new TextDecoder().decode(payload.sealed_env)).app_epoch, 2);
  assert.deepEqual(await open(pair, payload.sealed_env), { env: envs });
  await assert.rejects(encryptEnvPayload(client(3), envs, appId, noLegacy, 1, 2), /instead of the pinned 2/);
});

test('value specs go to allowed_envs and never into the encrypted payload', async () => {
  const withSpecs = [{ key: 'PORT', value: '8080', spec: ' int(1..=65535) ' }, { key: 'TOKEN', value: 't', spec: '' }];
  const sent = withSpecs.map(({ key, value }) => ({ key, value }));
  const unset = [...withSpecs, { key: 'NET', value: '', spec: '/a|b/' }, { key: 'EMPTY', value: '' }];
  assert.deepEqual(allowedEnvsOf(withSpecs), ['PORT: int(1..=65535)', 'TOKEN']);
  assert.deepEqual(allowedEnvsOf(envs), ['GREETING']);
  const existing = ['OLD', 'NET:/main|test:x/', 'PORT: int(1..)'];
  const kept = specEntries(existing);
  assert.deepEqual(kept, [{ key: 'NET', value: '', spec: '/main|test:x/' }, { key: 'PORT', value: '', spec: 'int(1..)' }]);
  assert.deepEqual(allowedEnvsOf(kept), ['NET: /main|test:x/', 'PORT: int(1..)']);
  assert.deepEqual(allowedEnvsOf(kept.slice(1)), ['PORT: int(1..)']);
  assert.deepEqual(allowedEnvsOf([{ key: 'A', value: '' }, ...kept, { key: 'PORT', value: '' }]), ['A', 'NET: /main|test:x/', 'PORT: int(1..)']);
  assert.deepEqual(replaceEnvs([...kept, { key: 'OLD', value: 'o' }], '# c\nTOKEN=t=1\n PORT = 80 \nbad\n=x'), [
    { key: 'TOKEN', value: 't=1' },
    { key: 'PORT', value: '80', spec: 'int(1..)' },
    { key: 'NET', value: '', spec: '/main|test:x/' },
  ]);

  const { pair, response } = await recipient();
  const payload = await encryptEnvPayload({
    getSealedEnvPubKey: async () => response,
    getAppEnvEncryptPubKey: noLegacy,
  }, unset, appId, noLegacy, 1);
  assert.deepEqual(await open(pair, payload.sealed_env), { env: [...sent, { key: 'EMPTY', value: '' }] });
  let legacyEnvs;
  await encryptEnvPayload({
    getSealedEnvPubKey: noLegacy,
    getAppEnvEncryptPubKey: async () => ({ public_key: new Uint8Array(32) }),
  }, withSpecs, appId, async (given) => { legacyEnvs = given; return new Uint8Array(); }, 0);
  assert.deepEqual(legacyEnvs, sent);
});

test('seals version 2 to the X-Wing key and never downgrades without it', async () => {
  const { xwingPair, response } = await recipient();
  for (const appEpoch of [0, 2]) {
    const payload = await encryptEnvPayload({
      getSealedEnvPubKey: async () => ({ ...response, app_epoch: appEpoch }),
      getAppEnvEncryptPubKey: noLegacy,
    }, envs, appId, noLegacy, 2);
    assert.deepEqual(await open(xwingPair, payload.sealed_env, undefined, 2), { env: envs });
    await assert.rejects(open(xwingPair, payload.sealed_env, 8, 2));
    assert.equal(Buffer.from(JSON.parse(new TextDecoder().decode(payload.sealed_env)).enc, 'base64').length, 1120);
  }
  for (const invalid of [
    { xwing_public_key: undefined }, { xwing_public_key: new Uint8Array() },
    { xwing_public_key: response.public_key }, { xwing_public_key: new Uint8Array(1217) },
  ]) {
    let legacyCalls = 0;
    await assert.rejects(encryptEnvPayload({
      getSealedEnvPubKey: async () => ({ ...response, ...invalid }),
      getAppEnvEncryptPubKey: async () => { legacyCalls++; return response; },
    }, envs, appId, noLegacy, 2), /X-Wing|invalid sealed env public key/);
    assert.equal(legacyCalls, 0);
  }
});

// A ListImages entry, which carries the raw metadata.json as its description.
const listedImage = (metadata) => ({ sealed_env: metadata.sealed_env, description: JSON.stringify(metadata) });

test('image metadata never selects a weaker version', () => {
  for (const [metadata, requested, version] of [
    [{}, 0, 0], [{ sealed_env: true, sealed_env_versions: [1, 2] }, 0, 0],
    [{ sealed_env: true, sealed_env_versions: [1, 2] }, undefined, 2], [{ sealed_env: true, sealed_env_versions: [2] }, undefined, 2],
    [{ sealed_env: true, sealed_env_versions: [1, 2] }, 1, 1], [{ sealed_env: true }, 1, 1],
    [{ sealed_env: true, sealed_env_versions: [] }, 1, 1],
  ]) {
    assert.equal(sealedEnvVersionOf(listedImage(metadata), requested), version);
  }
  assert.equal(sealedEnvVersionOf(undefined, 0), 0);
  for (const image of [undefined, listedImage({}), listedImage({ sealed_env: false, sealed_env_versions: [1, 2] })]) {
    for (const requested of [undefined, 1, 2]) {
      assert.throws(() => sealedEnvVersionOf(image, requested), /does not report SealedEnv support, so the image or the VMM may be outdated/);
    }
  }
  assert.throws(() => sealedEnvVersionOf(listedImage({ sealed_env: true })), /the image or the VMM may be outdated/);
  assert.throws(() => sealedEnvVersionOf(listedImage({ sealed_env: true, sealed_env_versions: [1] })), /version 2; upgrade it/);
  assert.throws(() => sealedEnvVersionOf(listedImage({ sealed_env: true, sealed_env_versions: [2] }), 1), /version 1$/);
  assert.throws(() => sealedEnvVersionOf({ sealed_env: true, description: 'not JSON' }), /the image or the VMM may be outdated/);
});

test('version 0 uses legacy encryption even with a capable KMS', async () => {
  const payload = await encryptEnvPayload({
    getSealedEnvPubKey: async () => { throw new Error('must not request SealedEnv'); },
    getAppEnvEncryptPubKey: async () => ({ public_key: new Uint8Array(32) }),
  }, envs, appId, async () => new Uint8Array([7]), 0);
  assert.deepEqual(payload, { encrypted_env: new Uint8Array([7]) });
});

test('uses and authenticates the app epoch returned by the KMS', async () => {
  const { pair, response } = await recipient();
  const payload = await encryptEnvPayload({
    getSealedEnvPubKey: async () => ({ ...response, app_epoch: 2 }),
    getAppEnvEncryptPubKey: noLegacy,
  }, envs, appId, noLegacy, 1);
  assert.deepEqual(await open(pair, payload.sealed_env), { env: envs });
  const envelope = JSON.parse(new TextDecoder().decode(payload.sealed_env));
  assert.equal(envelope.app_epoch, 2);
  envelope.app_epoch = 3;
  await assert.rejects(open(pair, new TextEncoder().encode(JSON.stringify(envelope))));
});

test('network, HTTP, authentication and unrelated service errors never downgrade', async () => {
  for (const error of [
    new RpcError(missing, 404), new RpcError(missing, 400),
    new RpcError(`Request failed with status=404 Not Found, error=${JSON.stringify({ error: missing })}`, 400),
    new Error('network failed'), new Error(missing), new RpcError('Not Found', 404),
    new RpcError(missing, 401), new RpcError(missing, 403), new RpcError(missing, 500),
    new RpcError('Service not found: DifferentMethod', 404),
    new RpcError('failed to validate the server attestation', 400),
    new RpcError(`Request failed with status=500 Internal Server Error, error={"error":"${missing}"}`, 400),
  ]) {
    await assert.rejects(encryptEnvPayload({
      getSealedEnvPubKey: async () => { throw error; },
      getAppEnvEncryptPubKey: noLegacy,
    }, envs, appId, noLegacy, 1), (actual) => actual === error);
  }
});

test('invalid key or epoch never downgrades after a successful key RPC', async () => {
  const { response } = await recipient();
  for (const invalid of [
    { public_key: new Uint8Array(31) }, { public_key: new Uint8Array(33) },
    { public_key: new Uint8Array(32) },
    { root_epoch: -1 }, { root_epoch: 1.5 }, { root_epoch: 0x100000000 },
  ]) {
    let legacyCalls = 0;
    await assert.rejects(encryptEnvPayload({
      getSealedEnvPubKey: async () => ({ ...response, ...invalid }),
      getAppEnvEncryptPubKey: async () => { legacyCalls++; return response; },
    }, envs, appId, noLegacy, 1));
    assert.equal(legacyCalls, 0);
  }
});

// Execute the shipped bundle with browser Web Crypto and protobuf transport.
// Vue lifecycle hooks are inert so tests do not start background polling.
function consoleApp(response, unsupported = false) {
  const calls = [];
  const alerts = [];
  let manager;
  const html = readFileSync(new URL('../dist/index.html', `file://${__filename}`), 'utf8');
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  const context = {
    crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer,
    btoa, atob, setTimeout, clearTimeout, console,
    localStorage: { getItem: () => null },
    alert: (message) => alerts.push(message),
    Vue: {
      ref: (value) => ({ value }), computed: (getter) => ({ get value() { return getter(); } }),
      watch: () => {}, onMounted: () => {},
      createApp: (app) => ({ mount: () => { manager = app.setup(); } }),
    },
    fetch: async (url, options) => {
      assert.equal(options.credentials, 'same-origin');
      assert.equal(options.headers['Content-Type'], 'application/octet-stream');
      const method = url.split('/').pop();
      if (method === 'GetSealedEnvPubKey') {
        calls.push({ method, request: vmm.AppId.decode(options.body) });
        if (unsupported) return new Response(prpc.PrpcError.encode({ message: missing }).finish(), { status: 404 });
        return new Response(vmm.SealedEnvPubKeyResponse.encode(response).finish());
      }
      if (method === 'GetAppEnvEncryptPubKey') {
        calls.push({ method });
        return new Response(vmm.PublicKeyResponse.encode({ public_key: response.public_key }).finish());
      }
      if (method === 'CreateVm' || method === 'UpdateVm') {
        const type = method === 'CreateVm' ? vmm.VmConfiguration : vmm.UpdateVmRequest;
        calls.push({ method, request: type.decode(options.body) });
        return new Response(new Uint8Array());
      }
      assert.equal(method, 'Status');
      return new Response(new Uint8Array());
    },
  };
  runInNewContext(scripts.at(-1)[1], context);
  return { manager, calls, alerts };
}

for (const [unsupported, capability, versions] of [
  [false, true, undefined], [true, true, undefined], [false, false, undefined], [false, true, [1, 2]],
]) {
  const legacy = !capability;
  const version = legacy ? 0 : versions ? 2 : 1;
  test(`browser bundle create and edit: capability=${capability}, versions=${versions}, missing RPC=${unsupported}`, async () => {
    const { pair: x25519Pair, xwingPair, response } = await recipient();
    const pair = version === 2 ? xwingPair : x25519Pair;
    const { manager, calls, alerts } = consoleApp(response, unsupported);
    manager.availableImages.value = [{
      name: 'test', ...listedImage({ sealed_env: capability, sealed_env_versions: versions }),
    }];
    Object.assign(manager.vmForm.value, {
      name: 'test', image: 'test', key_provider: 'kms', encryptedEnvs: envs,
      app_id: '', sealed_env_version: version,
    });
    await manager.createVm();
    if (unsupported && capability) {
      assert.equal(alerts.length, 1);
      assert.deepEqual(calls.map(call => call.method), ['GetSealedEnvPubKey']);
      return;
    }
    assert.deepEqual(alerts, []);
    const created = calls.find((call) => call.method === 'CreateVm').request;
    const expectedAppId = new Uint8Array(await webcrypto.subtle.digest('SHA-256', new TextEncoder().encode(created.compose_file))).slice(0, 20);
    if (capability) assert.deepEqual(new Uint8Array(calls[0].request.app_id), expectedAppId);
    else assert.equal(calls[0].method, 'GetAppEnvEncryptPubKey');
    Object.assign(manager.updateDialog.value, {
      vm: { id: 'vm', app_id: '11'.repeat(20), configuration: {}, appCompose: { docker_compose_file: '' } },
      image: 'test', resetSecrets: true, encryptedEnvs: [], sealed_env_version: version,
    });
    await manager.updateVM();
    assert.deepEqual(alerts, []);
    const edited = calls.find((call) => call.method === 'UpdateVm').request;
    for (const [request, entries] of [[created, envs], [edited, []]]) {
      if (legacy) {
        assert.ok(request.encrypted_env.length > 44);
        assert.equal(request.sealed_env.length, 0);
      } else {
        assert.equal(request.encrypted_env.length, 0);
        assert.deepEqual(await open(pair, request.sealed_env, undefined, version), { env: entries });
      }
    }
    calls.length = 0;
    manager.updateDialog.value.resetSecrets = false;
    await manager.updateVM();
    assert.equal(calls.some((call) => call.method.startsWith('Get')), false);
    const unchanged = calls.find((call) => call.method === 'UpdateVm').request;
    assert.equal(unchanged.sealed_env.length, 0);
    assert.equal(unchanged.encrypted_env.length, 0);
  });
}


test('create without KMS or without secrets does not request an encryption key', async () => {
  const { response } = await recipient();
  for (const fields of [
    { key_provider: 'none', encryptedEnvs: envs },
    { key_provider: 'kms', encryptedEnvs: [] },
  ]) {
    const { manager, calls, alerts } = consoleApp(response);
    Object.assign(manager.vmForm.value, { name: 'test', image: 'test', ...fields });
    await manager.createVm();
    assert.deepEqual(alerts, []);
    assert.equal(calls.some((call) => call.method.startsWith('Get')), false);
    const created = calls.find((call) => call.method === 'CreateVm').request;
    assert.equal(created.sealed_env.length, 0);
    assert.equal(created.encrypted_env.length, 0);
  }
});
