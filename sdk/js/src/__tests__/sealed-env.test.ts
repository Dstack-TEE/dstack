// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest'
import { Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core'
import { DhkemX25519HkdfSha256 } from '@hpke/dhkem-x25519'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { keccak_256 } from '@noble/hashes/sha3.js'
import { sealEnv } from '../seal-env'
import { verifySealedEnvPublicKey } from '../verify-env-encrypt-public-key'

describe('sealed env', () => {
  it.each([0, 2])('encrypts an HPKE envelope bound to both epochs (app %s)', async (appEpoch) => {
    const suite = new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() })
    const keys = await suite.kem.generateKeyPair()
    const publicKey = Buffer.from(await suite.kem.serializePublicKey(keys.publicKey)).toString('hex')
    const env = [{ key: 'MESSAGE', value: 'hello 世界' }]
    const sealed = JSON.parse(await sealEnv(env, publicKey, 3, appEpoch))
    expect(sealed.version).toBe(1)
    expect(sealed.root_epoch).toBe(3)
    expect(sealed.app_epoch).toBe(appEpoch)
    const params = { recipientKey: keys.privateKey, enc: Buffer.from(sealed.enc, 'base64'), info: new TextEncoder().encode(`dstack-sealed-env-v1:3:${appEpoch}`) }
    const ct = Buffer.from(sealed.ciphertext, 'base64')
    const plaintext = await suite.open(params, ct)
    expect(JSON.parse(new TextDecoder().decode(plaintext))).toEqual({ env })
    await expect(suite.open({ ...params, info: new TextEncoder().encode(`dstack-sealed-env-v1:4:${appEpoch}`) }, ct)).rejects.toThrow()
  })

  it('binds the public-key signature to app, epoch, key and timestamp', () => {
    const signer = new Uint8Array(32).fill(7)
    const app = Buffer.alloc(20, 1)
    const publicKey = Buffer.alloc(32, 2)
    const epoch = Buffer.alloc(4)
    epoch.writeUInt32BE(3)
    const timestamp = BigInt(Math.floor(Date.now() / 1000))
    const ts = Buffer.alloc(8)
    ts.writeBigUInt64BE(timestamp)
    const sign = (appEpoch: number) => {
      const appEpochBytes = Buffer.alloc(4)
      appEpochBytes.writeUInt32BE(appEpoch)
      const digest = keccak_256(Buffer.concat([Buffer.from('dstack-sealed-env-pubkey-v1:'), app, epoch, appEpochBytes, publicKey, ts]))
      const signed = secp256k1.sign(digest, signer, { prehash: false, format: 'recovered' })
      return Uint8Array.from([...signed.subarray(1), signed[0]])
    }
    const signature = sign(0)
    const trusted = '0x' + Buffer.from(secp256k1.getPublicKey(signer, true)).toString('hex')
    expect(verifySealedEnvPublicKey(publicKey, signature, app.toString('hex'), 3, 0, timestamp)).toBe(trusted)
    expect(verifySealedEnvPublicKey(publicKey, signature, app.toString('hex'), 4, 0, timestamp)).not.toBe(trusted)
    expect(verifySealedEnvPublicKey(publicKey, signature, app.toString('hex'), 3, 0, timestamp - 1000n)).toBeNull()
    expect(verifySealedEnvPublicKey(publicKey, signature, '01', 3, 0, timestamp)).toBeNull()

    const rotated = sign(2)
    expect(verifySealedEnvPublicKey(publicKey, rotated, app.toString('hex'), 3, 2, timestamp)).toBe(trusted)
    expect(verifySealedEnvPublicKey(publicKey, rotated, app.toString('hex'), 3, 0, timestamp)).not.toBe(trusted)
  })

  it.each([-1, 2 ** 32, 0.5, NaN])('rejects invalid epoch %s', async (epoch) => {
    await expect(sealEnv([], '', epoch, 0)).rejects.toThrow('uint32')
  })
})
