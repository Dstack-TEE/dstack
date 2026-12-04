// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

package dstack

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/hpke"
)

// SealEnv encrypts environment variables into a version 1 sealed-env JSON envelope.
// It uses HPKE base mode with X25519, HKDF-SHA256 and AES-256-GCM, binding
// rootEpoch and appEpoch in the info string. Pass the epochs GetSealedEnvPubKey
// returned with publicKeyHex: the guest decrypts with the key of the epochs the
// envelope names. publicKeyHex accepts an optional 0x prefix.
func SealEnv(envs []EnvVar, publicKeyHex string, rootEpoch, appEpoch uint32) (string, error) {
	return sealEnv(1, hpke.KEM_X25519_HKDF_SHA256, envs, publicKeyHex, rootEpoch, appEpoch)
}

// SealEnvV2 encrypts environment variables into a version 2 sealed-env JSON
// envelope, like SealEnv but with the post-quantum hybrid X-Wing KEM
// (ML-KEM-768 + X25519). Pass the xwing_public_key of a GetSealedEnvPubKey
// response checked with VerifySealedEnvPublicKeyV2.
func SealEnvV2(envs []EnvVar, xwingPublicKeyHex string, rootEpoch, appEpoch uint32) (string, error) {
	return sealEnv(2, hpke.KEM_XWING, envs, xwingPublicKeyHex, rootEpoch, appEpoch)
}

func sealEnv(version uint32, kem hpke.KEM, envs []EnvVar, publicKeyHex string, rootEpoch, appEpoch uint32) (string, error) {
	publicKeyHex = strings.TrimPrefix(strings.TrimPrefix(publicKeyHex, "0x"), "0X")
	key, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return "", fmt.Errorf("failed to decode public key: %w", err)
	}
	if size := kem.Scheme().PublicKeySize(); len(key) != size {
		return "", fmt.Errorf("invalid public key length: expected %d bytes, got %d", size, len(key))
	}
	publicKey, err := kem.Scheme().UnmarshalBinaryPublicKey(key)
	if err != nil {
		return "", fmt.Errorf("invalid public key: %w", err)
	}
	if envs == nil {
		envs = []EnvVar{}
	}
	plaintext, err := json.Marshal(struct {
		Env []EnvVar `json:"env"`
	}{envs})
	if err != nil {
		return "", fmt.Errorf("failed to marshal env vars: %w", err)
	}
	suite := hpke.NewSuite(kem, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)
	info := fmt.Sprintf("dstack-sealed-env-v%d:%d:%d", version, rootEpoch, appEpoch)
	sender, err := suite.NewSender(publicKey, []byte(info))
	if err != nil {
		return "", fmt.Errorf("failed to create HPKE sender: %w", err)
	}
	enc, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("failed to set up HPKE sender: %w", err)
	}
	ciphertext, err := sealer.Seal(plaintext, nil)
	if err != nil {
		return "", fmt.Errorf("failed to seal env vars: %w", err)
	}
	envelope, err := json.Marshal(struct {
		Version    uint32 `json:"version"`
		RootEpoch  uint32 `json:"root_epoch"`
		AppEpoch   uint32 `json:"app_epoch"`
		Enc        []byte `json:"enc"`
		Ciphertext []byte `json:"ciphertext"`
	}{version, rootEpoch, appEpoch, enc, ciphertext})
	if err != nil {
		return "", fmt.Errorf("failed to marshal sealed env: %w", err)
	}
	return string(envelope), nil
}
