// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

import { Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core';
import { DhkemX25519HkdfSha256 } from '@hpke/dhkem-x25519';
import { XWing } from '@hpke/hybridkem-x-wing';
import type { vmm as VmmTypes } from '../proto/vmm_rpc';

export type EnvEntry = { key: string; value: string; spec?: string };
/** 0 is the legacy X25519 format, which predates SealedEnv. */
export type SealedEnvVersion = 0 | 1 | 2;
type EnvPayload = { sealed_env?: Uint8Array; encrypted_env?: Uint8Array };
type KeyClient = {
  getSealedEnvPubKey(request: VmmTypes.ISealedEnvPubKeyRequest): Promise<VmmTypes.ISealedEnvPubKeyResponse>;
  getAppEnvEncryptPubKey(request: VmmTypes.IAppId): Promise<VmmTypes.IPublicKeyResponse>;
};

/** allowed_envs for `envs`, in their order: `NAME: spec` for a variable with a value spec, the plain name otherwise. */
export function allowedEnvsOf(envs: EnvEntry[]): string[] {
  const covered = new Set(envs.filter((env) => env.spec?.trim()).map((env) => env.key));
  const entries = envs.flatMap((env) => {
    if (env.spec?.trim()) return [`${env.key}: ${env.spec.trim()}`];
    return covered.has(env.key) ? [] : [env.key];
  });
  return [...new Set(entries)];
}

/** `envs` replaced by `KEY=VALUE` lines. Variables with a value spec stay, without a value if no line names them. */
export function replaceEnvs(envs: EnvEntry[], content: string): EnvEntry[] {
  const lines = content.split('\n').map((line) => line.trim())
    .filter((line) => !line.startsWith('#') && line.indexOf('=') > 0)
    .map((line) => ({ key: line.slice(0, line.indexOf('=')).trim(), value: line.slice(line.indexOf('=') + 1).trim() }))
    .filter((line) => line.key);
  const withSpec = envs.filter((env) => env.spec?.trim());
  const named = new Set(lines.map((line) => line.key));
  return [
    ...lines.flatMap((line) => {
      const rows = withSpec.filter((env) => env.key === line.key);
      return rows.length ? rows.map((env) => ({ ...env, value: line.value })) : [line];
    }),
    ...withSpec.filter((env) => !named.has(env.key)).map((env) => ({ ...env, value: '' })),
  ];
}

/** The `NAME: spec` entries of `allowedEnvs` as variables without a value, to edit or remove. */
export function specEntries(allowedEnvs: string[]): EnvEntry[] {
  return allowedEnvs.filter((entry) => entry.includes(':')).map((entry) => {
    const at = entry.indexOf(':');
    return { key: entry.slice(0, at), value: '', spec: entry.slice(at + 1).trim() };
  });
}

/**
 * SealedEnv version to seal for an image, 0 for legacy encryption.
 *
 * Version 2 is the default. The image metadata (`description`, the raw
 * metadata.json) comes from the host, so it can only refuse a version, never
 * select a weaker one; versions 1 and 0 must be `requested`. A SealedEnv image
 * without `sealed_env_versions` opens version 1 only.
 */
export function sealedEnvVersionOf(
  image?: { sealed_env?: boolean | null; description?: string | null },
  requested: SealedEnvVersion = 2,
): SealedEnvVersion {
  if (requested === 0) return 0;
  if (!image?.sealed_env) {
    throw new Error('the image does not report SealedEnv support, so the image or the VMM may be outdated; upgrade it, or choose the legacy X25519 format');
  }
  let versions: unknown;
  try {
    versions = JSON.parse(image.description || '{}')?.sealed_env_versions;
  } catch {
    // Unparsable metadata declares no versions.
  }
  const declared = Array.isArray(versions) && versions.length > 0;
  if (!(declared ? versions as unknown[] : [1]).includes(requested)) {
    const cause = declared ? '' : ': it reports no sealed_env_versions, so the image or the VMM may be outdated';
    const hint = requested === 1 ? '' : '; upgrade it, or choose to seal without post-quantum protection (SealedEnv version 1)';
    throw new Error(`the image does not open SealedEnv version ${requested}${cause}${hint}`);
  }
  return requested;
}

/** Keep key retrieval on the authenticated, same-origin VMM transport. */
export async function encryptEnvPayload(
  client: KeyClient,
  envs: EnvEntry[],
  appId: Uint8Array,
  encryptLegacy: (envs: EnvEntry[], key: Uint8Array) => Promise<Uint8Array>,
  sealedEnvVersion: SealedEnvVersion,
  pinnedAppEpoch?: number,
): Promise<EnvPayload> {
  // A variable listed only for its value spec stays unset rather than set to the empty string.
  envs = envs.filter((env) => env.value !== '' || !env.spec?.trim()).map(({ key, value }) => ({ key, value }));
  const legacyPayload = async () => {
    const legacy = await client.getAppEnvEncryptPubKey({ app_id: appId });
    return { encrypted_env: await encryptLegacy(envs, legacy.public_key) };
  };
  if (!sealedEnvVersion) return legacyPayload();
  const response = await client.getSealedEnvPubKey(
    pinnedAppEpoch === undefined ? { app_id: appId } : { app_id: appId, app_epoch: pinnedAppEpoch },
  );
  const epoch = response.root_epoch;
  const appEpoch = response.app_epoch ?? 0;
  if (!Number.isInteger(appEpoch) || appEpoch < 0 || appEpoch > 0xffffffff) throw new Error('invalid app epoch');
  if (pinnedAppEpoch !== undefined && appEpoch !== pinnedAppEpoch) {
    throw new Error(`the KMS returned the key of app epoch ${appEpoch} instead of the pinned ${pinnedAppEpoch}; it may predate app epoch selection`);
  }
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
    throw new Error('invalid sealed env public key response');
  }
  // The host can strip the X-Wing key from the response, so its absence must not select version 1.
  const [kem, key, keySize] = sealedEnvVersion === 2
    ? [new XWing(), response.xwing_public_key, 1216]
    : [new DhkemX25519HkdfSha256(), response.public_key, 32];
  if (sealedEnvVersion === 2 && !key?.length) {
    throw new Error('the KMS returned no X-Wing SealedEnv key; upgrade the KMS, or choose to seal without post-quantum protection (SealedEnv version 1)');
  }
  if (key?.length !== keySize) throw new Error('invalid sealed env public key response');
  const suite = new CipherSuite({ kem, kdf: new HkdfSha256(), aead: new Aes256Gcm() });
  const recipientPublicKey = await suite.kem.deserializePublicKey(new Uint8Array(key));
  const { enc, ct } = await suite.seal({
    recipientPublicKey,
    info: new TextEncoder().encode(`dstack-sealed-env-v${sealedEnvVersion}:${epoch}:${appEpoch}`),
  }, new TextEncoder().encode(JSON.stringify({ env: envs })));
  const base64 = (bytes: ArrayBuffer) => btoa(Array.from(new Uint8Array(bytes), (byte) => String.fromCharCode(byte)).join(''));
  return { sealed_env: new TextEncoder().encode(JSON.stringify({
    version: sealedEnvVersion,
    root_epoch: epoch,
    app_epoch: appEpoch,
    enc: base64(enc),
    ciphertext: base64(ct),
  })) };
}
