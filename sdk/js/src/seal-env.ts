// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

import { Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core'
import { DhkemX25519HkdfSha256 } from '@hpke/dhkem-x25519'
import { XWing } from '@hpke/hybridkem-x-wing'
import type { EnvVar } from './encrypt-env-vars'

const suites = {
  1: new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() }),
  2: new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm() }),
}

function hexToBytes(hex: string): Uint8Array {
  const value = hex.replace(/^0x/i, '')
  if (!/^[0-9a-f]*$/i.test(value) || value.length % 2 !== 0) {
    throw new Error('invalid sealed env public key')
  }
  return Uint8Array.from(value.match(/../g) ?? [], (byte) => parseInt(byte, 16))
}

function base64(bytes: ArrayBuffer): string {
  return btoa(Array.from(new Uint8Array(bytes), (byte) => String.fromCharCode(byte)).join(''))
}

async function seal(
  version: 1 | 2,
  envs: EnvVar[],
  publicKeyHex: string,
  rootEpoch: number,
  appEpoch: number,
): Promise<string> {
  if (!Number.isInteger(rootEpoch) || rootEpoch < 0 || rootEpoch > 0xffffffff) {
    throw new Error('rootEpoch must be a uint32')
  }
  if (!Number.isInteger(appEpoch) || appEpoch < 0 || appEpoch > 0xffffffff) throw new Error('appEpoch must be a uint32')
  const suite = suites[version]
  const publicKey = await suite.kem.deserializePublicKey(hexToBytes(publicKeyHex))
  const info = new TextEncoder().encode(`dstack-sealed-env-v${version}:${rootEpoch}:${appEpoch}`)
  const plaintext = new TextEncoder().encode(JSON.stringify({ env: envs }))
  const { enc, ct } = await suite.seal({ recipientPublicKey: publicKey, info }, plaintext)
  return JSON.stringify({
    version,
    root_epoch: rootEpoch,
    app_epoch: appEpoch,
    enc: base64(enc),
    ciphertext: base64(ct),
  })
}

/** Encrypt environment variables into the version-1 (X25519) `.sealed-env` envelope. */
export async function sealEnv(
  envs: EnvVar[],
  publicKeyHex: string,
  rootEpoch: number,
  appEpoch: number,
): Promise<string> {
  return seal(1, envs, publicKeyHex, rootEpoch, appEpoch)
}

/**
 * Encrypt environment variables into the version-2 `.sealed-env` envelope with
 * the post-quantum hybrid X-Wing KEM. Pass the `xwing_public_key` of a
 * `GetSealedEnvPubKey` response checked with {@link verifySealedEnvPublicKeyV2}.
 */
export async function sealEnvV2(
  envs: EnvVar[],
  xwingPublicKeyHex: string,
  rootEpoch: number,
  appEpoch: number,
): Promise<string> {
  return seal(2, envs, xwingPublicKeyHex, rootEpoch, appEpoch)
}
