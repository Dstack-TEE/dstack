// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

package dstack

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp256k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

const (
	defaultVerifyMaxAgeSeconds     uint64 = 300
	defaultVerifyFutureSkewSeconds uint64 = 60
)

// VerifyEnvEncryptPublicKeyOptions configures timestamp validation for signature verification.
type VerifyEnvEncryptPublicKeyOptions struct {
	MaxAgeSeconds     uint64
	FutureSkewSeconds uint64
}

func normalizeVerifyOptions(opts *VerifyEnvEncryptPublicKeyOptions) (maxAgeSeconds uint64, futureSkewSeconds uint64) {
	maxAgeSeconds = defaultVerifyMaxAgeSeconds
	futureSkewSeconds = defaultVerifyFutureSkewSeconds
	if opts == nil {
		return
	}
	if opts.MaxAgeSeconds > 0 {
		maxAgeSeconds = opts.MaxAgeSeconds
	}
	if opts.FutureSkewSeconds > 0 {
		futureSkewSeconds = opts.FutureSkewSeconds
	}
	return
}

func buildVerifyMessage(publicKey []byte, appID string) ([]byte, error) {
	prefix := []byte("dstack-env-encrypt-pubkey")

	cleanAppID := appID
	if strings.HasPrefix(appID, "0x") {
		cleanAppID = appID[2:]
	}

	appIDBytes, err := hex.DecodeString(cleanAppID)
	if err != nil {
		return nil, err
	}

	separator := []byte(":")
	return bytes.Join([][]byte{prefix, separator, appIDBytes, publicKey}, nil), nil
}

func keccak256(data []byte) []byte {
	hasher := sha3.NewLegacyKeccak256()
	hasher.Write(data)
	return hasher.Sum(nil)
}

func toCompactSignature(signature []byte) ([]byte, error) {
	if len(signature) != 65 {
		return nil, nil
	}

	recovery := signature[64]
	if recovery >= 27 {
		recovery -= 27
	}
	if recovery > 3 {
		return nil, nil
	}

	compact := make([]byte, 65)
	compact[0] = 27 + recovery + 4 // compressed key
	copy(compact[1:33], signature[:32])
	copy(compact[33:65], signature[32:64])
	return compact, nil
}

func recoverCompressedPublicKey(message []byte, signature []byte) ([]byte, error) {
	if len(signature) != 65 {
		return nil, nil
	}

	compactSig, err := toCompactSignature(signature)
	if err != nil || compactSig == nil {
		return nil, err
	}

	messageHash := keccak256(message)
	pubKey, _, err := secp256k1ecdsa.RecoverCompact(compactSig, messageHash)
	if err != nil {
		return nil, nil
	}

	compressed := pubKey.SerializeCompressed()
	result := make([]byte, 2+hex.EncodedLen(len(compressed)))
	result[0] = '0'
	result[1] = 'x'
	hex.Encode(result[2:], compressed)
	return result, nil
}

// VerifyEnvEncryptPublicKey verifies the signature of a public key (legacy format without timestamp).
func VerifyEnvEncryptPublicKey(publicKey []byte, signature []byte, appID string) ([]byte, error) {
	message, err := buildVerifyMessage(publicKey, appID)
	if err != nil {
		return nil, nil
	}
	return recoverCompressedPublicKey(message, signature)
}

// VerifyEnvEncryptPublicKeyWithTimestamp verifies a public-key signature with timestamp freshness checks.
//
// Message format:
//
//	prefix + ":" + app_id + timestamp_be_u64 + public_key
func VerifyEnvEncryptPublicKeyWithTimestamp(
	publicKey []byte,
	signature []byte,
	appID string,
	timestamp uint64,
	opts *VerifyEnvEncryptPublicKeyOptions,
) ([]byte, error) {
	if len(signature) != 65 {
		return nil, nil
	}

	if err := verifyKeyTimestamp(timestamp, opts); err != nil {
		return nil, err
	}

	baseMessage, err := buildVerifyMessage(publicKey, appID)
	if err != nil {
		return nil, nil
	}

	timestampBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timestampBytes, timestamp)
	message := append(append([]byte{}, baseMessage[:len(baseMessage)-len(publicKey)]...), timestampBytes...)
	message = append(message, publicKey...)

	return recoverCompressedPublicKey(message, signature)
}

// VerifySignatureSimple is a simplified version for basic signature verification.
func VerifySignatureSimple(message []byte, signature []byte, expectedPubKey []byte) bool {
	if len(signature) != 65 {
		return false
	}

	pubKey, err := secp256k1.ParsePubKey(expectedPubKey)
	if err != nil {
		return false
	}

	r := new(secp256k1.ModNScalar)
	s := new(secp256k1.ModNScalar)
	if r.SetByteSlice(signature[:32]) {
		return false
	}
	if s.SetByteSlice(signature[32:64]) {
		return false
	}

	sig := secp256k1ecdsa.NewSignature(r, s)
	return sig.Verify(keccak256(message), pubKey)
}

func verifyKeyTimestamp(timestamp uint64, opts *VerifyEnvEncryptPublicKeyOptions) error {
	maxAgeSeconds, futureSkewSeconds := normalizeVerifyOptions(opts)
	now := uint64(time.Now().Unix())
	if timestamp > now {
		if timestamp-now > futureSkewSeconds {
			return fmt.Errorf("timestamp is too far in the future")
		}
	} else if now-timestamp > maxAgeSeconds {
		return fmt.Errorf("timestamp is too old: %ds > %ds", now-timestamp, maxAgeSeconds)
	}

	return nil
}

// VerifySealedEnvPublicKey recovers the compressed secp256k1 signer as 0x-prefixed
// hex bytes, matching VerifyEnvEncryptPublicKey. A nil opts uses a maximum age of
// 300 seconds and a future clock skew of 60 seconds. Epoch and timestamp widths
// are enforced by their uint32 and uint64 types.
//
// Recovery alone does not establish trust. Before calling SealEnv, check that
// rootEpoch is the expected epoch and compare the returned signer with its trusted
// rootEpoch(epoch).k256Pubkey or an independently configured epoch pin.
func VerifySealedEnvPublicKey(
	publicKey []byte,
	signature []byte,
	appID string,
	rootEpoch uint32,
	appEpoch uint32,
	timestamp uint64,
	opts *VerifyEnvEncryptPublicKeyOptions,
) ([]byte, error) {
	return verifySealedEnvKey("dstack-sealed-env-pubkey-v1:", 32, publicKey, signature, appID, rootEpoch, appEpoch, timestamp, opts)
}

// VerifySealedEnvPublicKeyV2 is VerifySealedEnvPublicKey for the xwing_public_key
// and xwing_signature of a GetSealedEnvPubKey response, before calling SealEnvV2.
// The same trust requirements apply to the returned signer.
func VerifySealedEnvPublicKeyV2(
	xwingPublicKey []byte,
	xwingSignature []byte,
	appID string,
	rootEpoch uint32,
	appEpoch uint32,
	timestamp uint64,
	opts *VerifyEnvEncryptPublicKeyOptions,
) ([]byte, error) {
	return verifySealedEnvKey("dstack-sealed-env-pubkey-v2:", 1216, xwingPublicKey, xwingSignature, appID, rootEpoch, appEpoch, timestamp, opts)
}

func verifySealedEnvKey(
	prefix string,
	keySize int,
	publicKey []byte,
	signature []byte,
	appID string,
	rootEpoch uint32,
	appEpoch uint32,
	timestamp uint64,
	opts *VerifyEnvEncryptPublicKeyOptions,
) ([]byte, error) {
	if len(publicKey) != keySize {
		return nil, fmt.Errorf("invalid public key length: expected %d bytes, got %d", keySize, len(publicKey))
	}
	if len(signature) != 65 {
		return nil, fmt.Errorf("invalid signature length: expected 65 bytes, got %d", len(signature))
	}
	cleanAppID := appID
	if strings.HasPrefix(appID, "0x") || strings.HasPrefix(appID, "0X") {
		cleanAppID = appID[2:]
	}
	app, err := hex.DecodeString(cleanAppID)
	if err != nil {
		return nil, fmt.Errorf("invalid app ID: %w", err)
	}
	if len(app) != 20 {
		return nil, fmt.Errorf("invalid app ID length: expected 20 bytes, got %d", len(app))
	}
	if err := verifyKeyTimestamp(timestamp, opts); err != nil {
		return nil, err
	}
	var epochBytes [4]byte
	var timestampBytes [8]byte
	binary.BigEndian.PutUint32(epochBytes[:], rootEpoch)
	binary.BigEndian.PutUint64(timestampBytes[:], timestamp)
	appBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(appBytes, appEpoch)
	message := bytes.Join([][]byte{[]byte(prefix), app, epochBytes[:], appBytes, publicKey, timestampBytes[:]}, nil)
	signer, err := recoverCompressedPublicKey(message, signature)
	if err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, fmt.Errorf("invalid sealed env public key signature")
	}
	return signer, nil
}
