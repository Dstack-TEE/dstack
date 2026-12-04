// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest'
import { Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core'
import { DhkemX25519HkdfSha256 } from '@hpke/dhkem-x25519'
import { XWing } from '@hpke/hybridkem-x-wing'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { keccak_256 } from '@noble/hashes/sha3.js'
import { sealEnv, sealEnvV2 } from '../seal-env'
import { verifySealedEnvPublicKey, verifySealedEnvPublicKeyV2 } from '../verify-env-encrypt-public-key'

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

  it.each([0, 2])('seals a version-2 X-Wing envelope bound to both epochs (app %s)', async (appEpoch) => {
    const suite = new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm() })
    const keys = await suite.kem.generateKeyPair()
    const publicKey = Buffer.from(await suite.kem.serializePublicKey(keys.publicKey)).toString('hex')
    const env = [{ key: 'MESSAGE', value: 'hello 世界' }]
    const sealed = JSON.parse(await sealEnvV2(env, publicKey, 3, appEpoch))
    expect(sealed).toMatchObject({ version: 2, root_epoch: 3, app_epoch: appEpoch })
    const enc = Buffer.from(sealed.enc, 'base64')
    expect(enc.length).toBe(1120)
    const ct = Buffer.from(sealed.ciphertext, 'base64')
    const open = (info: string) => suite.open({ recipientKey: keys.privateKey, enc, info: new TextEncoder().encode(info) }, ct)
    expect(JSON.parse(new TextDecoder().decode(await open(`dstack-sealed-env-v2:3:${appEpoch}`)))).toEqual({ env })
    await expect(open(`dstack-sealed-env-v1:3:${appEpoch}`)).rejects.toThrow()
    await expect(sealEnvV2(env, '00'.repeat(32), 3, appEpoch)).rejects.toThrow()
  })

  it('binds the X-Wing public-key signature to the v2 context', () => {
    const signer = new Uint8Array(32).fill(7)
    const app = Buffer.alloc(20, 1)
    const publicKey = Buffer.alloc(1216, 2)
    const timestamp = Math.floor(Date.now() / 1000)
    const sign = (prefix: string) => {
      const fields = Buffer.alloc(16)
      fields.writeUInt32BE(3, 0)
      fields.writeUInt32BE(2, 4)
      fields.writeBigUInt64BE(BigInt(timestamp), 8)
      const digest = keccak_256(Buffer.concat([Buffer.from(prefix), app, fields.subarray(0, 8), publicKey, fields.subarray(8)]))
      const signed = secp256k1.sign(digest, signer, { prehash: false, format: 'recovered' })
      return Uint8Array.from([...signed.subarray(1), signed[0]])
    }
    const trusted = '0x' + Buffer.from(secp256k1.getPublicKey(signer, true)).toString('hex')
    const appId = app.toString('hex')
    const signature = sign('dstack-sealed-env-pubkey-v2:')
    expect(verifySealedEnvPublicKeyV2(publicKey, signature, appId, 3, 2, timestamp)).toBe(trusted)
    expect(verifySealedEnvPublicKeyV2(publicKey, signature, appId, 4, 2, timestamp)).not.toBe(trusted)
    expect(verifySealedEnvPublicKeyV2(publicKey, signature, appId, 3, 1, timestamp)).not.toBe(trusted)
    expect(verifySealedEnvPublicKeyV2(publicKey, signature, appId, 3, 2, timestamp - 1000)).toBeNull()
    expect(verifySealedEnvPublicKeyV2(publicKey.subarray(0, 32), signature, appId, 3, 2, timestamp)).toBeNull()
    expect(verifySealedEnvPublicKey(publicKey, signature, appId, 3, 2, timestamp)).toBeNull()
    const historical = sign('dstack-sealed-env-pubkey-historical-v2:')
    expect(verifySealedEnvPublicKeyV2(publicKey, historical, appId, 3, 2, timestamp)).not.toBe(trusted)
  })

  it.each([-1, 2 ** 32, 0.5, NaN])('rejects invalid epoch %s', async (epoch) => {
    await expect(sealEnv([], '', epoch, 0)).rejects.toThrow('uint32')
  })
})
