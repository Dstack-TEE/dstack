// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

// The `dstack.guest.v1` surface: the recommended client, and what the
// unsuffixed `DstackClient` names since 0.6.0.

import { validateTimeoutMs, send_rpc_request, type SendRpcRequestOptions } from './send-rpc-request'
import {
  to_hex, throwOnRpcError, resolveDstackEndpoint,
  decode_hex, from_hex, require_string, to_list,
} from './shared'

/**
 * Decode a `bytes` field, treating an absent key as the empty default.
 *
 * `os_image_hash` and `mr_aggregated` are the two that get this. Both are
 * plain `bytes` in the proto, so a current agent always sends them -- empty
 * when it could not compute one. Reading a missing key as those same empty
 * bytes rather than an error keeps a degraded `Info` readable instead of
 * unparseable, and costs nothing, because neither field means anything
 * unattested anyway.
 *
 * Absent only. An explicit `null` is a malformed value, not an omission, and
 * is rejected -- which is also what `#[serde(default)]` does in Rust and what
 * a defaulted pydantic field does in Python.
 */
function from_optional_hex(value: unknown, field: string): Uint8Array {
  return value === undefined ? new Uint8Array(0) : decode_hex(value, field)
}

export interface IssueCertOptionsV1 {
  subject?: string;
  altNames?: string[];
  usageRaTls?: boolean;
  usageServerAuth?: boolean;
  usageClientAuth?: boolean;
  withAppInfo?: boolean;
  // Certificate validity start (seconds since UNIX epoch).
  notBefore?: number;
  // Certificate validity end (seconds since UNIX epoch).
  notAfter?: number;
}

export interface IssueCertResponseV1 {
  __name__: Readonly<'IssueCertResponseV1'>

  /**
   * The private key the agent generated for this certificate, PEM-encoded.
   *
   * PEM and nothing else. v0 attached a raw-bytes accessor here, but it existed
   * to feed the key into the blockchain adapters, and v1 has no chain-flavored
   * surface: this is TLS material, PEM is what a TLS stack takes, and a caller
   * who genuinely wants DER converts it with a standard library. The other
   * three SDKs' v1 clients return the PEM string alone too.
   */
  key: string
  /** The certificate chain, leaf first, each entry PEM-encoded. */
  certificate_chain: string[]
}

export interface GetKeyResponseV1 {
  __name__: Readonly<'GetKeyResponseV1'>

  /** The derived private key: 32 raw bytes for every algorithm (the FIPS 204 seed for ML-DSA). */
  key: Uint8Array
  /** SEC1 compressed (33 bytes) for secp256k1, raw (32 bytes) for ed25519, FIPS 204 encoded (1952 or 2592 bytes) for ml-dsa-65 or ml-dsa-87. */
  public_key: Uint8Array
  /** Two links: the app root key over the v1 key claim, then the KMS root key. */
  signature_chain: Uint8Array[]
  /** KMS root key epoch the key was derived from. */
  root_epoch: number
  app_epoch: number
}

/**
 * A derived symmetric secret.
 *
 * `console.log`, `util.inspect` and `JSON.stringify` of the response show the
 * length of the secret and never its bytes, so a stray log line does not
 * disclose it. Read `secret` to use it; a copy made with spread has no such
 * protection.
 */
export interface GetSecretResponseV1 {
  __name__: Readonly<'GetSecretResponseV1'>

  /** The derived secret, as many bytes as were asked for. It has no public key and no chain. */
  secret: Uint8Array
  /** KMS root and application key epochs the secret was derived from. Store them next to whatever the secret protects. */
  root_epoch: number
  app_epoch: number
}

export interface AttestResponseV1 {
  __name__: Readonly<'AttestResponseV1'>

  attestation: Uint8Array

  /**
   * The GPU evidence nvattest recorded at boot, in the same bundle shape
   * {@link DstackClientV1.attestGpu} returns, so one parser serves both. Empty
   * unless the request asked for it and the guest has boot-time output --
   * absence is the empty array, not a sentinel.
   *
   * Not bound to `report_data`: nvattest ran at boot against its own nonce.
   * Bind it by replaying the runtime event log and comparing sha256 of each
   * bundle's `evidence` against `evidence_sha256` in the measured
   * `gpu-attestation` event.
   */
  boottime_gpu_evidence: GpuEvidenceBundleV1[]
}

/**
 * One vendor's GPU evidence, however it was obtained.
 *
 * Shared by {@link DstackClientV1.attestGpu} and
 * {@link AttestResponseV1.boottime_gpu_evidence}; dispatch on `vendor` and
 * `format`, because the two sources answer different questions and a verifier
 * for one does not appraise the other:
 *
 * - `nvidia-nvattest-collect-evidence-json-v1` -- collected on demand by
 *   `attestGpu`, against the nonce you passed.
 * - `nvidia-nvattest-boottime-json-v1` -- the record written at boot, carried
 *   by `attest`.
 */
export interface GpuEvidenceBundleV1 {
  /** Stable GPU vendor identifier, for example `nvidia`. */
  vendor: string
  /** Vendor-specific evidence format and version. */
  format: string
  /**
   * Opaque vendor-native evidence bytes, exactly as the vendor emitted them
   * (hex-encoded by the JSON RPC, decoded here).
   *
   * Byte-exact by design: for a boot-time bundle the binding rule is sha256
   * over precisely these bytes, compared against `evidence_sha256` in the
   * measured `gpu-attestation` event, so parsing and re-serialising the JSON
   * breaks the comparison.
   */
  evidence: Uint8Array
}

/** A bundle as it arrives, before `evidence` is decoded. */
type GpuEvidenceBundleV1Wire = Omit<GpuEvidenceBundleV1, 'evidence'> & { evidence: string }

export interface AttestGpuResponseV1 {
  __name__: Readonly<'AttestGpuResponseV1'>

  bundles: GpuEvidenceBundleV1[]
}

/**
 * Identity and configuration. Not attestation.
 *
 * The measurement registers and the event log are deliberately absent -- they
 * belong to `attest()`, which returns them quote-backed. Nothing here arrives
 * with a quote behind it, so confirm anything you rely on against an
 * attestation.
 *
 * `app_id`, `compose_hash`, `instance_id`, `device_id`, `os_image_hash` and
 * `mr_aggregated` are `bytes` in the proto and `Uint8Array` here, lowercase hex
 * only on the wire; the rest are plain strings, with the three document fields
 * carrying JSON owned by someone else (see `docs/guest-api-v1.md`).
 */
export interface InfoResponseV1 {
  __name__: Readonly<'InfoResponseV1'>

  app_id: Uint8Array
  app_name: string
  compose_hash: Uint8Array
  /**
   * The app-compose document, verbatim. `compose_hash` is sha256 over exactly
   * these bytes, so do not parse and re-serialize before hashing: key order,
   * whitespace and unknown fields all change the digest.
   */
  app_compose: string
  instance_id: Uint8Array
  /** Identifies the host machine, not this instance. */
  device_id: Uint8Array
  os_image_hash: Uint8Array
  mr_aggregated: Uint8Array
  vm_config: string
  key_provider_info: string
  cloud_vendor: string
  cloud_product: string
}

/**
 * `InfoResponseV1` as it arrives: identity fields hex, everything else final.
 *
 * `os_image_hash` and `mr_aggregated` are optional here rather than on the
 * wire: the proto declares them plain `bytes` and the agent always sends them,
 * but a response that omits one is read as empty rather than rejected.
 */
type InfoResponseV1Wire =
  Omit<InfoResponseV1, '__name__' | 'app_id' | 'compose_hash' | 'instance_id'
    | 'device_id' | 'os_image_hash' | 'mr_aggregated'>
  & {
    app_id: string
    compose_hash: string
    instance_id: string
    device_id: string
    os_image_hash?: string
    mr_aggregated?: string
  }

export interface VersionResponseV1 {
  __name__: Readonly<'VersionResponseV1'>

  version: string
  rev: string
}

/**
 * Reject anything but bytes on a request path.
 *
 * v0 took a `string` here and UTF-8 encoded it, which reads as a convenience
 * until the string is a hex digest: `attest('deadbeef')` committed to the
 * eight ASCII characters rather than the four bytes they spell, with nothing
 * to say so. v1 refuses the ambiguity, and the runtime check is not redundant
 * with the parameter type -- a JavaScript caller, or TypeScript with an `any`
 * from `JSON.parse`, reaches this with a string and no compiler in the way.
 */
function require_bytes(value: unknown, param: string): Buffer | Uint8Array {
  if (typeof value === 'string') {
    throw new Error(
      `${param} must be bytes, not a string: use Buffer.from(value, 'utf8') to ` +
      `attest the text, or Buffer.from(value, 'hex') if it is a hex digest`
    )
  }
  if (!(value instanceof Uint8Array)) {
    throw new Error(`${param} must be a Buffer or Uint8Array`)
  }
  return value
}

/**
 * Read a `string` field, or say which one was not a string.
 *
 * The interfaces in this file declare these `string`, and a spread of the raw
 * JSON quietly hands back `undefined` for a key the response omitted -- so
 * `info().app_compose.length` throws on a value the compiler called safe.
 * proto3 has no presence for a scalar `string`, so absence is the empty
 * default, matching Rust's `#[serde(default)]` and pydantic's field default.
 * A present-but-not-a-string value is still an error.
 */
function to_string(value: unknown, field: string): string {
  if (value === undefined) {
    return ''
  }
  return require_string(value, field)
}

/** Decode an optional proto uint32 scalar, whose absent wire default is zero. */
function to_uint32(value: unknown, field: string): number {
  if (value === undefined) {
    return 0
  }
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new Error(`the agent returned a malformed ${field}: expected a uint32`)
  }
  return value
}

/**
 * Read a numeric field that is always on the wire, zero included.
 *
 * `GetSecret`'s epochs are the case: no agent that serves the method omits
 * them, so a response without one did not come from a working agent, and a
 * silent zero would have the caller store the wrong epoch next to its data.
 */
function require_uint32(value: unknown, field: string): number {
  if (value === undefined || value === null) {
    throw new Error(`the agent returned no ${field}`)
  }
  return to_uint32(value, field)
}

/**
 * Keep a secret out of `console.log`, `util.inspect` and `JSON.stringify`.
 *
 * Node prints every byte of a `Uint8Array` it finds in an object, and JSON
 * loggers serialize it index by index. Both hooks are non-enumerable, so they
 * do not show up as fields of the response.
 */
function redact_secret_when_printed<T extends { secret: Uint8Array }>(response: T): T {
  const printed = () => ({ ...response, secret: `<${response.secret.length} bytes redacted>` })
  Object.defineProperty(response, Symbol.for('nodejs.util.inspect.custom'), { value: printed })
  Object.defineProperty(response, 'toJSON', { value: printed })
  return response
}

/**
 * Decode the bundles a v1 RPC returned.
 *
 * Shared by `attest` and `attestGpu` so both hand back the same object shape,
 * which is the point of the wire message being shared.
 */
function to_gpu_evidence_bundles(
  bundles: unknown, field: string, whenAbsent: 'empty' | 'error',
): GpuEvidenceBundleV1[] {
  return to_list(bundles, field, whenAbsent).map((bundle, i) => {
    if (bundle === null || typeof bundle !== 'object') {
      throw new Error(`the agent returned a malformed ${field}[${i}]: expected an object`)
    }
    const wire = bundle as GpuEvidenceBundleV1Wire
    return Object.freeze({
      vendor: require_string(wire.vendor, `${field}[${i}].vendor`),
      format: require_string(wire.format, `${field}[${i}].format`),
      evidence: from_hex(wire.evidence, `${field}[${i}].evidence`),
    })
  })
}

/**
 * Client for `dstack.guest.v1`, served at `/v1/<Method>` by dstack 0.6.0 and later.
 *
 * Seven methods, no more: v1 serves only what needs the TEE -- deriving keys
 * and secrets from the app root, and attesting. `sign`, `verify`, `getQuote`, `gpuInfo` and
 * `emitEvent` are absent by design, not by oversight; see `docs/guest-api-v1.md`.
 *
 * A v1 key is NOT the v0 key of the same name. v1 derives under its own HKDF
 * salt and binds the algorithm into the derivation, so `getKey('storage-encryption',
 * 'secp256k1')` here returns different material than `DstackClientV0.getKey`
 * ever did, and secp256k1 and ed25519 no longer share one secret. There is no
 * compatibility mode.
 *
 * An agent that predates v1 has no `/v1` mount, so it answers with a plain
 * HTTP 404 page rather than a JSON error. `version()` is the cheapest probe.
 */
export class DstackClientV1 {
  protected endpoint: string
  protected timeoutMs?: number

  constructor(endpoint: string | undefined = undefined, options: { timeoutMs?: number } = {}) {
    validateTimeoutMs(options.timeoutMs)
    this.endpoint = resolveDstackEndpoint(endpoint)
    this.timeoutMs = options.timeoutMs
  }

  protected request<T = any>(
    endpoint: string, path: string, payload: string, options: SendRpcRequestOptions = {},
  ): Promise<T> {
    return send_rpc_request<T>(endpoint, path, payload, this.timeoutMs, options)
  }

  /**
   * Issue a certificate for this application.
   *
   * The key is freshly generated on every call and is not derived from the app
   * identity: two identical requests produce two unrelated keys. Use
   * {@link getKey} for stable, attestable material.
   */
  async issueCert(options: IssueCertOptionsV1 = {}): Promise<IssueCertResponseV1> {
    const {
      subject = '',
      altNames = [],
      usageRaTls = false,
      usageServerAuth = true,
      usageClientAuth = false,
      withAppInfo = false,
      notBefore,
      notAfter,
    } = options;

    const raw: Record<string, any> = {
      subject,
      usage_ra_tls: usageRaTls,
      usage_server_auth: usageServerAuth,
      usage_client_auth: usageClientAuth,
      with_app_info: withAppInfo,
    }
    if (altNames && altNames.length) {
      raw['alt_names'] = altNames
    }
    // Both are `optional` on the wire, so send them only when asked for rather
    // than pinning a validity window the caller never chose.
    if (notBefore !== undefined) {
      raw['not_before'] = notBefore
    }
    if (notAfter !== undefined) {
      raw['not_after'] = notAfter
    }
    const result = await this.request<{ key: string, certificate_chain: string[] }>(
      this.endpoint, '/v1/IssueCert', JSON.stringify(raw))
    throwOnRpcError(result)
    return Object.freeze({
      key: to_string(result.key, 'key'),
      certificate_chain: to_list(result.certificate_chain, 'certificate_chain', 'error')
        .map((cert, i) => to_string(cert, `certificate_chain[${i}]`)),
      __name__: 'IssueCertResponseV1' as const,
    })
  }

  /**
   * Derive an application key from `(domain, algorithm)`.
   *
   * `domain` is an opaque domain-separation string, not a DNS name and not a
   * path: derivation is flat, so `a/b` is not a child of `a` and no key derived
   * here can derive another.
   *
   * @param domain Caller-chosen domain-separation string. May be empty.
   * @param algorithm Exactly `secp256k1`, `ed25519`, `ml-dsa-65` or `ml-dsa-87`. No default, no `k256` alias.
   */
  async getKey(domain: string, algorithm: string, rootEpoch?: number, appEpoch?: number): Promise<GetKeyResponseV1> {
    // v0 defaulted an empty algorithm to secp256k1, which let a typo hand back a
    // key of the wrong type under a name the caller thought meant something else.
    if (!algorithm) {
      throw new Error('algorithm is required, use "secp256k1", "ed25519", "ml-dsa-65" or "ml-dsa-87"')
    }
    // Unset is the current KMS root key epoch; name an older one only to migrate off it.
    if (rootEpoch !== undefined && (!Number.isInteger(rootEpoch) || rootEpoch < 0 || rootEpoch > 0xffffffff)) {
      throw new Error('rootEpoch must be a uint32')
    }
    if (appEpoch !== undefined && (!Number.isInteger(appEpoch) || appEpoch < 0 || appEpoch > 0xffffffff)) {
      throw new Error('appEpoch must be a uint32')
    }
    const payload = JSON.stringify({ domain, algorithm, root_epoch: rootEpoch, app_epoch: appEpoch })
    const result = await this.request<{
      key: string,
      public_key: string,
      signature_chain: string[],
      root_epoch?: unknown,
      app_epoch?: unknown,
    }>(this.endpoint, '/v1/GetKey', payload)
    throwOnRpcError(result)
    const responseRootEpoch = to_uint32(result.root_epoch, 'root_epoch')
    const responseAppEpoch = to_uint32(result.app_epoch, 'app_epoch')
    // An agent older than the epoch fields ignores the selectors and omits them.
    if ((rootEpoch !== undefined && (result.root_epoch === undefined || responseRootEpoch !== rootEpoch)) ||
        (appEpoch !== undefined && (result.app_epoch === undefined || responseAppEpoch !== appEpoch))) {
      throw new Error('GetKey returned different epochs than requested')
    }
    return Object.freeze({
      key: from_hex(result.key, 'key'),
      public_key: from_hex(result.public_key, 'public_key'),
      signature_chain: to_list(result.signature_chain, 'signature_chain', 'error')
        .map((link, i) => from_hex(link, `signature_chain[${i}]`)),
      root_epoch: responseRootEpoch,
      app_epoch: responseAppEpoch,
      __name__: 'GetKeyResponseV1' as const,
    })
  }

  /**
   * Derive a symmetric secret from `(domain, length)`.
   *
   * Use this, not {@link getKey}, for material that must stay secret: it has no
   * public key and no signature chain to publish by accident. A shorter secret
   * is not the beginning of a longer one, and the secret for a domain is
   * unrelated to every key of that domain.
   *
   * The agent serves secrets only under a KMS root epoch of key format v2.
   * Under any other root the call fails with `HTTP 501`, and retrying does not
   * help. An agent that predates the method answers `HTTP 404`,
   * `Service not found: GetSecret`.
   *
   * The response does not serialize its secret: `JSON.stringify`, and anything
   * built on it such as Node IPC or a JSON logger, gets the string
   * `<N bytes redacted>` in its place, without an error. To pass the secret
   * on, read `secret` and encode it yourself.
   *
   * @param domain Caller-chosen domain-separation string. May be empty.
   * @param length Length of the secret in bytes, from 16 to 64. No default.
   * @param rootEpoch KMS root key epoch to derive from; unset is the current one.
   * @param appEpoch Application key epoch to derive from; unset is the current one.
   */
  async getSecret(domain: string, length: number, rootEpoch?: number, appEpoch?: number): Promise<GetSecretResponseV1> {
    if (!Number.isInteger(length) || length < 16 || length > 64) {
      throw new Error('length must be between 16 and 64 bytes')
    }
    if (rootEpoch !== undefined && (!Number.isInteger(rootEpoch) || rootEpoch < 0 || rootEpoch > 0xffffffff)) {
      throw new Error('rootEpoch must be a uint32')
    }
    if (appEpoch !== undefined && (!Number.isInteger(appEpoch) || appEpoch < 0 || appEpoch > 0xffffffff)) {
      throw new Error('appEpoch must be a uint32')
    }
    const payload = JSON.stringify({ domain, length, root_epoch: rootEpoch, app_epoch: appEpoch })
    const result = await this.request<{
      secret: string,
      root_epoch?: unknown,
      app_epoch?: unknown,
    }>(this.endpoint, '/v1/GetSecret', payload, { secretResponse: true })
    throwOnRpcError(result)
    // Unlike GetKey, no agent that serves GetSecret omits the epochs: both are
    // always on the wire, zero included.
    const responseRootEpoch = require_uint32(result.root_epoch, 'root_epoch')
    const responseAppEpoch = require_uint32(result.app_epoch, 'app_epoch')
    if ((rootEpoch !== undefined && responseRootEpoch !== rootEpoch) ||
        (appEpoch !== undefined && responseAppEpoch !== appEpoch)) {
      throw new Error('GetSecret returned different epochs than requested')
    }
    const secret = from_hex(result.secret, 'secret')
    if (secret.length !== length) {
      throw new Error('GetSecret returned a secret of the wrong length')
    }
    return Object.freeze(redact_secret_when_printed({
      secret,
      root_epoch: responseRootEpoch,
      app_epoch: responseAppEpoch,
      __name__: 'GetSecretResponseV1' as const,
    }))
  }

  /**
   * Produce a versioned attestation over the given report data.
   *
   * The only CVM attestation entry point in v1: the attestation already carries
   * the TDX quote and the event log, so there is no separate `getQuote`.
   *
   * @param report_data 1 to 64 bytes, zero-padded on the right to 64 by the
   * agent. Bytes only: v0 also took a string and UTF-8 encoded it, which
   * silently attested the characters of a hex digest rather than the digest.
   * @param include_boottime_gpu_evidence Also return the boot-time GPU evidence,
   * as the same {@link GpuEvidenceBundleV1} list `attestGpu` returns, so a
   * verifier gets both in one round trip. It is not bound to `report_data`.
   */
  async attest(
    report_data: Buffer | Uint8Array,
    include_boottime_gpu_evidence: boolean = false,
  ): Promise<AttestResponseV1> {
    const bytes = require_bytes(report_data, 'report data')
    if (bytes.length === 0) {
      throw new Error('report data must not be empty')
    }
    if (bytes.length > 64) {
      throw new Error(`report data must be at most 64 bytes, but received ${bytes.length}`)
    }
    const hex = to_hex(bytes)
    const payload = JSON.stringify({ report_data: hex, include_boottime_gpu_evidence })
    const result = await this.request<{
      attestation: string,
      boottime_gpu_evidence?: GpuEvidenceBundleV1Wire[],
    }>(this.endpoint, '/v1/Attest', payload)
    throwOnRpcError(result)
    return Object.freeze({
      __name__: 'AttestResponseV1' as const,
      attestation: from_hex(result.attestation, 'attestation'),
      boottime_gpu_evidence: to_gpu_evidence_bundles(
        result.boottime_gpu_evidence, 'boottime_gpu_evidence', 'empty'),
    })
  }

  /**
   * Collect GPU attestation evidence now, against a nonce you choose.
   *
   * Returns vendor-native evidence, not a verdict: select a verifier from each
   * bundle's `vendor` and `format`, then check the signature, certificate chain,
   * measurements and the embedded nonce yourself. Evidence does not by itself
   * bind the GPU to this CVM.
   *
   * @param nonce Exactly 32 bytes, passed to the GPU verbatim. SPDM fixes the
   * length; hash a longer challenge yourself. Bytes only, for the same reason
   * `attest` takes bytes only -- and a 32-character string would have passed
   * the length check.
   */
  async attestGpu(nonce: Buffer | Uint8Array): Promise<AttestGpuResponseV1> {
    const bytes = require_bytes(nonce, 'nonce')
    if (bytes.length !== 32) {
      throw new Error(`nonce must be exactly 32 bytes, but received ${bytes.length}`)
    }
    const payload = JSON.stringify({ nonce: to_hex(bytes) })
    const result = await this.request<{
      bundles?: GpuEvidenceBundleV1Wire[],
    }>(this.endpoint, '/v1/AttestGpu', payload)
    throwOnRpcError(result)
    return Object.freeze({
      bundles: to_gpu_evidence_bundles(result.bundles, 'bundles', 'error'),
      __name__: 'AttestGpuResponseV1' as const,
    })
  }

  /** Return this application's identity and configuration. */
  async info(): Promise<InfoResponseV1> {
    const result = await this.request<InfoResponseV1Wire>(this.endpoint, '/v1/Info', '{}')
    throwOnRpcError(result)
    return Object.freeze({
      app_id: from_hex(result.app_id, 'app_id'),
      app_name: to_string(result.app_name, 'app_name'),
      compose_hash: from_hex(result.compose_hash, 'compose_hash'),
      instance_id: from_hex(result.instance_id, 'instance_id'),
      device_id: from_hex(result.device_id, 'device_id'),
      os_image_hash: from_optional_hex(result.os_image_hash, 'os_image_hash'),
      mr_aggregated: from_optional_hex(result.mr_aggregated, 'mr_aggregated'),
      app_compose: to_string(result.app_compose, 'app_compose'),
      vm_config: to_string(result.vm_config, 'vm_config'),
      key_provider_info: to_string(result.key_provider_info, 'key_provider_info'),
      cloud_vendor: to_string(result.cloud_vendor, 'cloud_vendor'),
      cloud_product: to_string(result.cloud_product, 'cloud_product'),
      __name__: 'InfoResponseV1' as const,
    })
  }

  /** Return the guest agent version. Also the cheapest probe for v1 support. */
  async version(): Promise<VersionResponseV1> {
    const result = await this.request<{ version: string, rev: string }>(this.endpoint, '/v1/Version', '{}')
    throwOnRpcError(result)
    return Object.freeze({
      version: to_string(result.version, 'version'),
      rev: to_string(result.rev, 'rev'),
      __name__: 'VersionResponseV1' as const,
    })
  }
}

/**
 * The recommended client: `dstack.guest.v1`.
 *
 * This alias used to mean `DstackClientV0`. Code that upgrades without
 * changing the name fails loudly rather than quietly deriving different keys:
 * the v1 signatures differ, and `getKey` requires `algorithm` explicitly, so a
 * v0 call site stops compiling (or throws) instead of returning wrong material.
 * To stay on the frozen surface, import `DstackClientV0` by name from the
 * package root -- `client-v0` is an internal module, not an export path.
 */
export const DstackClient = DstackClientV1
export type DstackClient = DstackClientV1
