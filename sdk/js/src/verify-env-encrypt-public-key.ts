// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

import { keccak_256 } from "@noble/hashes/sha3.js"
import { secp256k1 } from "@noble/curves/secp256k1.js"

const DEFAULT_MAX_AGE_SECONDS = 300

export interface VerifyOptions {
  /** Maximum age of the signed response in seconds. Default: 300 (5 minutes). */
  maxAgeSeconds?: number
}

function bigintToBeBytes(value: bigint, length: number): Uint8Array {
  const bytes = new Uint8Array(length)
  for (let i = length - 1; i >= 0; i--) {
    bytes[i] = Number(value & 0xffn)
    value >>= 8n
  }
  return bytes
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.startsWith("0x") || hex.startsWith("0X")) hex = hex.slice(2)
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substr(i, 2), 16)
  }
  return bytes
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

function recoverSigner(
  messageHash: Uint8Array,
  signature: Uint8Array,
): string | null {
  try {
    const sigBytes = signature.slice(0, 64)
    const recovery = signature[64]
    const recoveredPubKey = secp256k1.Signature.fromBytes(sigBytes, "compact")
      .addRecoveryBit(recovery)
      .recoverPublicKey(messageHash)
    return "0x" + bytesToHex(recoveredPubKey.toBytes(true))
  } catch (error) {
    console.error("signature verification failed:", error)
    return null
  }
}

/**
 * Verify a timestamp-protected KMS env-encrypt public key signature.
 *
 * Returns the signer's compressed secp256k1 public key on success, or `null`
 * on failure (bad length, expired timestamp, invalid signature).
 */
export function verifyEnvEncryptPublicKey(
  publicKey: Uint8Array,
  signature: Uint8Array,
  appId: string,
  timestamp: bigint | number,
  options?: VerifyOptions,
): string | null {
  if (signature.length !== 65) return null

  const ts = typeof timestamp === "bigint" ? timestamp : BigInt(timestamp)
  const maxAge = options?.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS
  const now = BigInt(Math.floor(Date.now() / 1000))
  const age = now - ts
  if (age < -60n) {
    console.error("timestamp is too far in the future")
    return null
  }
  if (age > BigInt(maxAge)) {
    console.error(`timestamp is too old: ${age}s > ${maxAge}s`)
    return null
  }

  const appIdBytes = hexToBytes(appId)
  if (!appIdBytes) return null

  const prefix = new TextEncoder().encode("dstack-env-encrypt-pubkey")
  const separator = new TextEncoder().encode(":")
  const timestampBytes = bigintToBeBytes(ts, 8)
  const message = concat(
    prefix,
    separator,
    appIdBytes,
    timestampBytes,
    publicKey,
  )
  return recoverSigner(keccak_256(message), signature)
}

/**
 * @deprecated Use {@link verifyEnvEncryptPublicKey} with timestamp. Legacy
 * signatures do not protect against replay attacks.
 */
export function verifyEnvEncryptPublicKeyLegacy(
  publicKey: Uint8Array,
  signature: Uint8Array,
  appId: string,
): string | null {
  if (signature.length !== 65) return null

  const appIdBytes = hexToBytes(appId)
  if (!appIdBytes) return null

  const prefix = new TextEncoder().encode("dstack-env-encrypt-pubkey")
  const separator = new TextEncoder().encode(":")
  const message = concat(prefix, separator, appIdBytes, publicKey)
  return recoverSigner(keccak_256(message), signature)
}

function verifySealedEnvKey(
  prefix: string,
  keySize: number,
  publicKey: Uint8Array,
  signature: Uint8Array,
  appId: string,
  rootEpoch: number,
  appEpoch: number,
  timestamp: bigint | number,
  options?: VerifyOptions,
): string | null {
  if (publicKey.length !== keySize || signature.length !== 65) return null
  if ([rootEpoch, appEpoch].some((epoch) => !Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff)) return null
  const app = hexToBytes(appId)
  if (!app || app.length !== 20) return null
  if (typeof timestamp === 'number' && !Number.isSafeInteger(timestamp)) return null
  const ts = BigInt(timestamp)
  if (ts < 0n || ts > 0xffffffffffffffffn) return null
  const maxAge = options?.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS
  if (!Number.isSafeInteger(maxAge) || maxAge < 0) return null
  const age = BigInt(Math.floor(Date.now() / 1000)) - ts
  if (age < -60n || age > BigInt(maxAge)) return null
  return recoverSigner(keccak_256(concat(
    new TextEncoder().encode(prefix),
    app,
    bigintToBeBytes(BigInt(rootEpoch), 4),
    bigintToBeBytes(BigInt(appEpoch), 4),
    publicKey,
    bigintToBeBytes(ts, 8),
  )), signature)
}

/**
 * Recover the epoch root signer of a SealedEnv public-key response.
 * Compare the returned key with a trusted rootEpoch(epoch).k256Pubkey or pin.
 */
export function verifySealedEnvPublicKey(
  publicKey: Uint8Array,
  signature: Uint8Array,
  appId: string,
  rootEpoch: number,
  appEpoch: number,
  timestamp: bigint | number,
  options?: VerifyOptions,
): string | null {
  return verifySealedEnvKey('dstack-sealed-env-pubkey-v1:', 32, publicKey, signature, appId, rootEpoch, appEpoch, timestamp, options)
}

/**
 * Recover the epoch root signer of a response's `xwing_public_key` from its
 * `xwing_signature`, for {@link sealEnvV2}. Compare the returned key with a
 * trusted rootEpoch(epoch).k256Pubkey or pin.
 */
export function verifySealedEnvPublicKeyV2(
  xwingPublicKey: Uint8Array,
  xwingSignature: Uint8Array,
  appId: string,
  rootEpoch: number,
  appEpoch: number,
  timestamp: bigint | number,
  options?: VerifyOptions,
): string | null {
  return verifySealedEnvKey('dstack-sealed-env-pubkey-v2:', 1216, xwingPublicKey, xwingSignature, appId, rootEpoch, appEpoch, timestamp, options)
}
