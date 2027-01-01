// SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

// Exercises DstackClientV1 against the simulator, which serves the real v1
// handlers -- so these tests pin the wire encoding, not a hand-written mock.

package dstack_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Dstack-TEE/dstack/sdk/go/dstack"
)

func TestV1Version(t *testing.T) {
	client := dstack.NewDstackClientV1()
	resp, err := client.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if resp.Version == "" {
		t.Error("expected version to not be empty")
	}
}

func TestV1GetKey(t *testing.T) {
	client := dstack.NewDstackClientV1()

	for _, tc := range []struct {
		algorithm string
		pubKeyLen int
	}{
		{"secp256k1", 33},
		{"ed25519", 32},
	} {
		resp, err := client.GetKey(context.Background(), "storage-encryption", tc.algorithm)
		if err != nil {
			t.Fatalf("%s: %v", tc.algorithm, err)
		}

		if len(resp.Key) != 32 {
			t.Errorf("%s: expected a 32-byte key, got %d", tc.algorithm, len(resp.Key))
		}
		if len(resp.PublicKey) != tc.pubKeyLen {
			t.Errorf("%s: expected a %d-byte public key, got %d", tc.algorithm, tc.pubKeyLen, len(resp.PublicKey))
		}
		// [0] the app root key over the v1 key claim, [1] the KMS root key over
		// the app root public key.
		if len(resp.SignatureChain) != 2 {
			t.Errorf("%s: expected 2 chain links, got %d", tc.algorithm, len(resp.SignatureChain))
		}
		for i, link := range resp.SignatureChain {
			if len(link) != 65 {
				t.Errorf("%s: chain link %d is %d bytes, want a 65-byte recoverable signature",
					tc.algorithm, i, len(link))
			}
		}
	}
}

// A key from another epoch than the one asked for must not pass as the requested one.
func TestV1GetKeyRejectsUnrequestedEpochs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"key":             strings.Repeat("aa", 32),
			"public_key":      strings.Repeat("bb", 33),
			"signature_chain": []string{},
			"root_epoch":      1,
			"app_epoch":       2,
		})
	}))
	defer server.Close()
	client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
	epoch := func(e uint32) *uint32 { return &e }

	for _, tc := range []struct{ root, app *uint32 }{
		{epoch(0), nil},
		{nil, epoch(1)},
		{epoch(1), epoch(3)},
	} {
		_, err := client.GetKeyAtEpochs(context.Background(), "d", "secp256k1", tc.root, tc.app)
		if err == nil || !strings.Contains(err.Error(), "different epochs than requested") {
			t.Errorf("root %v app %v: expected an epoch mismatch error, got %v", tc.root, tc.app, err)
		}
	}
	resp, err := client.GetKeyAtEpochs(context.Background(), "d", "secp256k1", epoch(1), epoch(2))
	if err != nil {
		t.Fatal(err)
	}
	if resp.RootEpoch != 1 || resp.AppEpoch != 2 {
		t.Errorf("unexpected epochs: root %d app %d", resp.RootEpoch, resp.AppEpoch)
	}
}

func TestV1GetKeyEpochWireNamesAndDefaults(t *testing.T) {
	zero := uint32(0)
	for _, tc := range []struct {
		name  string
		epoch *uint32
	}{
		{"current", nil},
		{"explicit_zero", &zero},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Error(err)
				}
				for _, field := range []string{"root_epoch", "app_epoch"} {
					raw, present := payload[field]
					if tc.epoch == nil && present || tc.epoch != nil && string(raw) != "0" {
						t.Errorf("unexpected %s in request: %s", field, raw)
					}
				}
				epochs := ""
				if tc.epoch != nil {
					epochs = `,"root_epoch":0,"app_epoch":0`
				}
				_, _ = w.Write([]byte(`{"key":"aa","public_key":"bb","signature_chain":[]` + epochs + `}`))
			}))
			defer server.Close()
			client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
			res, err := client.GetKeyAtEpochs(context.Background(), "d", "secp256k1", tc.epoch, tc.epoch)
			if err != nil {
				t.Fatal(err)
			}
			if res.RootEpoch != 0 || res.AppEpoch != 0 {
				t.Errorf("omitted response epochs should default to zero, got %d/%d", res.RootEpoch, res.AppEpoch)
			}
		})
	}
}

// An agent older than the epoch fields ignores the selectors and omits them.
func TestV1GetKeyRejectsOmittedEpochsWhenRequested(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"key":"aa","public_key":"bb","signature_chain":[]}`))
	}))
	defer server.Close()
	client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
	zero := uint32(0)
	for _, tc := range []struct{ root, app *uint32 }{{&zero, nil}, {nil, &zero}} {
		_, err := client.GetKeyAtEpochs(context.Background(), "d", "secp256k1", tc.root, tc.app)
		if err == nil || !strings.Contains(err.Error(), "different epochs than requested") {
			t.Errorf("root %v app %v: expected an epoch mismatch error, got %v", tc.root, tc.app, err)
		}
	}
}

func TestV1GetKeyRejectsNullResponseEpochs(t *testing.T) {
	zero := uint32(0)
	for _, epochs := range []string{`"root_epoch":null,"app_epoch":0`, `"root_epoch":0,"app_epoch":null`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"key":"aa","public_key":"bb","signature_chain":[],` + epochs + `}`))
		}))
		client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
		_, err := client.GetKeyAtEpochs(context.Background(), "d", "secp256k1", &zero, &zero)
		server.Close()
		if err == nil {
			t.Errorf("accepted null as a confirmed zero epoch: %s", epochs)
		}
	}
}

// v1 binds the algorithm into the derivation, so the two curves no longer share
// one 32-byte secret the way they did on the frozen surface.
func TestV1GetKeyIsDomainSeparated(t *testing.T) {
	client := dstack.NewDstackClientV1()
	ctx := context.Background()

	k256, err := client.GetKey(ctx, "storage-encryption", "secp256k1")
	if err != nil {
		t.Fatal(err)
	}
	ed, err := client.GetKey(ctx, "storage-encryption", "ed25519")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k256.Key, ed.Key) {
		t.Error("expected the algorithm to be bound into the derivation")
	}

	other, err := client.GetKey(ctx, "other", "secp256k1")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k256.Key, other.Key) {
		t.Error("expected two domains to yield unrelated keys")
	}

	// Derivation is stable for a given (domain, algorithm).
	again, err := client.GetKey(ctx, "storage-encryption", "secp256k1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k256.Key, again.Key) {
		t.Error("expected the same domain and algorithm to derive the same key")
	}
}

// v1 keys are not v0 keys, so a caller cannot migrate a name across surfaces and
// expect the same material back. Nothing in the SDK smooths this over.
func TestV1GetKeyDiffersFromV0(t *testing.T) {
	ctx := context.Background()

	v1Resp, err := dstack.NewDstackClientV1().GetKey(ctx, "storage-encryption", "secp256k1")
	if err != nil {
		t.Fatal(err)
	}
	v0Resp, err := dstack.NewDstackClientV0().GetKey(ctx, "storage-encryption", "", "secp256k1")
	if err != nil {
		t.Fatal(err)
	}
	v0Key, err := v0Resp.DecodeKey()
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(v1Resp.Key, v0Key) {
		t.Error("v1 must derive different key material than v0 for the same name")
	}
}

// The algorithm is required and has no alias: v1 refuses to guess what a caller
// meant rather than handing back a key of a type they did not ask for.
func TestV1GetKeyRejectsMissingOrUnknownAlgorithms(t *testing.T) {
	client := dstack.NewDstackClientV1()
	ctx := context.Background()

	_, err := client.GetKey(ctx, "storage-encryption", "")
	if err == nil {
		t.Fatal("expected an empty algorithm to be rejected")
	}
	if !strings.Contains(err.Error(), "algorithm is required") {
		t.Errorf("expected the error to name the missing algorithm, got: %v", err)
	}

	// Rejected client-side, so this never reaches the wire.
	if strings.Contains(err.Error(), "unexpected status code") {
		t.Error("expected the empty algorithm to be caught before the request was sent")
	}

	for _, algorithm := range []string{"k256", "secp256k1_prehashed", "rsa"} {
		if _, err := client.GetKey(ctx, "storage-encryption", algorithm); err == nil {
			t.Errorf("expected algorithm %q to be rejected", algorithm)
		}
	}
}

// The simulator's keys come from no KMS, so it has no app key seed and must
// refuse a secret. The status and the agent's reason both have to reach the
// caller: 501 means stop, where a 4xx would mean "fix the request".
func TestV1GetSecretIsRefusedWithoutAnAppKeySeed(t *testing.T) {
	client := dstack.NewDstackClientV1()
	_, err := client.GetSecret(context.Background(), "storage-encryption", 32)
	if err == nil {
		t.Fatal("expected the simulator to refuse a secret")
	}
	for _, want := range []string{"501", "key format v2"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("expected %q in the error, got: %v", want, err)
		}
	}
}

// The second simulator has an app key seed, the root the vectors in
// `docs/guest-api-v1.md` were generated from, so a real agent has to answer
// with exactly those bytes, in the encoding this client decodes.
func TestV1GetSecretDerivesTheCommittedVectors(t *testing.T) {
	endpoint := os.Getenv("DSTACK_SIMULATOR_V2_ENDPOINT")
	if endpoint == "" {
		t.Fatal("DSTACK_SIMULATOR_V2_ENDPOINT must point at the simulator with an app key seed")
	}
	client := dstack.NewDstackClientV1(dstack.WithEndpoint(endpoint))
	for _, tc := range []struct {
		length   uint32
		expected string
	}{
		{32, "2ac0df1b075d893f10ce39795cfb67230716d7721e9b1f4302a14b3b981254af"},
		{16, "cd51e1aee9e86ce39634fc39757ba320"},
	} {
		resp, err := client.GetSecret(context.Background(), "storage-encryption", tc.length)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(resp.Secret); got != tc.expected {
			t.Errorf("length %d: expected %s, got %s", tc.length, tc.expected, got)
		}
		if resp.RootEpoch != 0 || resp.AppEpoch != 0 {
			t.Errorf("unexpected epochs: root %d app %d", resp.RootEpoch, resp.AppEpoch)
		}
	}
}

func TestV1GetSecretRejectsABadLengthBeforeTheRoundTrip(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the agent must not be asked, got %s", r.URL.Path)
	}))
	defer server.Close()
	client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
	for _, length := range []uint32{0, 15, 65} {
		_, err := client.GetSecret(context.Background(), "d", length)
		if err == nil || !strings.Contains(err.Error(), "between 16 and 64 bytes") {
			t.Errorf("length %d: unexpected error: %v", length, err)
		}
	}
}

// A stub agent answers every request with a 32-byte secret under root epoch 1
// and app epoch 2, and records what it was sent.
func TestV1GetSecretChecksTheEpochsAndTheLength(t *testing.T) {
	var payload map[string]json.RawMessage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/GetSecret" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		payload = nil
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		_, _ = w.Write([]byte(`{"secret":"` + strings.Repeat("aa", 32) + `","root_epoch":1,"app_epoch":2}`))
	}))
	defer server.Close()
	client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
	ctx := context.Background()
	epoch := func(v uint32) *uint32 { return &v }

	resp, err := client.GetSecretAtEpochs(ctx, "d", 32, epoch(1), epoch(2))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(resp.Secret, bytes.Repeat([]byte{0xaa}, 32)) {
		t.Errorf("expected the hex-decoded secret, got %x", resp.Secret)
	}
	if resp.RootEpoch != 1 || resp.AppEpoch != 2 {
		t.Errorf("unexpected epochs: root %d app %d", resp.RootEpoch, resp.AppEpoch)
	}
	if string(payload["length"]) != "32" || string(payload["root_epoch"]) != "1" || string(payload["app_epoch"]) != "2" {
		t.Errorf("unexpected request: %v", payload)
	}

	// Unset selectors are left out, so the agent uses its current epochs.
	if _, err := client.GetSecret(ctx, "d", 32); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"root_epoch", "app_epoch"} {
		if _, present := payload[field]; present {
			t.Errorf("unexpected %s in request", field)
		}
	}

	for _, tc := range []struct{ root, app *uint32 }{{epoch(0), nil}, {nil, epoch(1)}} {
		_, err := client.GetSecretAtEpochs(ctx, "d", 32, tc.root, tc.app)
		if err == nil || !strings.Contains(err.Error(), "different epochs than requested") {
			t.Errorf("unexpected error: %v", err)
		}
	}
	if _, err := client.GetSecret(ctx, "d", 16); err == nil || !strings.Contains(err.Error(), "wrong length") {
		t.Errorf("unexpected error: %v", err)
	}
}

// secretAgent answers every GetSecret request with body.
func secretAgent(t *testing.T, body string) *dstack.DstackClientV1 {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
}

// Both epochs are part of every GetSecret answer, zero included. A response
// without one is refused even when the caller named no epoch, and the error
// does not repeat the secret.
func TestV1GetSecretNeedsBothEpochsInTheAnswer(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	zero := uint32(0)
	for _, tc := range []struct{ epochs, missing string }{
		{``, "root_epoch"},
		{`,"app_epoch":0`, "root_epoch"},
		{`,"root_epoch":0`, "app_epoch"},
		{`,"root_epoch":null,"app_epoch":0`, "root_epoch"},
	} {
		client := secretAgent(t, `{"secret":"`+secret+`"`+tc.epochs+`}`)
		for _, requested := range []*uint32{nil, &zero} {
			_, err := client.GetSecretAtEpochs(context.Background(), "d", 32, requested, requested)
			if err == nil || !strings.Contains(err.Error(), "no "+tc.missing+" in response") {
				t.Errorf("%q: unexpected error: %v", tc.epochs, err)
				continue
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("the error repeats the secret: %v", err)
			}
		}
	}
}

// Epoch zero is a value: an answer that names it is accepted, with and without
// a request for it.
func TestV1GetSecretAcceptsAnExplicitEpochZero(t *testing.T) {
	client := secretAgent(t, `{"secret":"`+strings.Repeat("ab", 32)+`","root_epoch":0,"app_epoch":0}`)
	ctx := context.Background()
	zero, one := uint32(0), uint32(1)
	for _, tc := range []struct{ root, app *uint32 }{{nil, nil}, {&zero, &zero}, {&zero, nil}} {
		resp, err := client.GetSecretAtEpochs(ctx, "d", 32, tc.root, tc.app)
		if err != nil {
			t.Fatal(err)
		}
		if resp.RootEpoch != 0 || resp.AppEpoch != 0 {
			t.Errorf("unexpected epochs: root %d app %d", resp.RootEpoch, resp.AppEpoch)
		}
	}
	_, err := client.GetSecretAtEpochs(ctx, "d", 32, &one, nil)
	if err == nil || !strings.Contains(err.Error(), "different epochs than requested") {
		t.Errorf("unexpected error: %v", err)
	}
}

// A malformed epoch is named, and the answer is not repeated in the error.
func TestV1GetSecretRejectsAMalformedEpoch(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	for _, epoch := range []string{`"1"`, `-1`, `4294967296`, `1.5`} {
		client := secretAgent(t, `{"secret":"`+secret+`","root_epoch":`+epoch+`,"app_epoch":0}`)
		_, err := client.GetSecret(context.Background(), "d", 32)
		if err == nil || !strings.Contains(err.Error(), "malformed root_epoch") {
			t.Errorf("%s: unexpected error: %v", epoch, err)
		}
	}
}

// Default formatting and log/slog show the length of a secret and never its
// bytes: 0xab is 171, and base64 of it starts with "q6ur".
func TestV1GetSecretResponseDoesNotFormatTheSecret(t *testing.T) {
	resp := &dstack.GetSecretV1Response{Secret: bytes.Repeat([]byte{0xab}, 32), RootEpoch: 3, AppEpoch: 1}
	var logged bytes.Buffer
	// No timestamp, whose digits could look like a leak.
	options := &slog.HandlerOptions{ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
		if attr.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return attr
	}}
	slog.New(slog.NewJSONHandler(&logged, options)).Info("derived", "response", resp, "value", *resp)
	slog.New(slog.NewTextHandler(&logged, options)).Info("derived", "response", resp, "value", *resp)

	outputs := []string{logged.String()}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		outputs = append(outputs, fmt.Sprintf(verb, resp), fmt.Sprintf(verb, *resp))
	}
	outputs = append(outputs, fmt.Sprint(resp), fmt.Sprintln(*resp))
	for _, output := range outputs {
		for _, leak := range []string{"171", "abab", "ABAB", "q6ur"} {
			if strings.Contains(output, leak) {
				t.Errorf("the secret is in the output: %s", output)
			}
		}
		if !strings.Contains(output, "32 bytes redacted") {
			t.Errorf("expected the redaction marker, got: %s", output)
		}
	}
	if !strings.Contains(outputs[1], "RootEpoch:3 AppEpoch:1") {
		t.Errorf("expected the epochs to stay readable, got: %s", outputs[1])
	}
}

func TestV1Attest(t *testing.T) {
	client := dstack.NewDstackClientV1()
	resp, err := client.Attest(context.Background(), []byte("test"), false)
	if err != nil {
		t.Fatal(err)
	}

	if len(resp.Attestation) == 0 {
		t.Error("expected attestation to not be empty")
	}
}

// The simulator has no boot-time GPU output, which is the case worth pinning:
// absence is the empty slice, not a sentinel a caller has to test for.
func TestV1AttestBoottimeGpuEvidenceIsEmptyWithoutGpuOutput(t *testing.T) {
	client := dstack.NewDstackClientV1()
	resp, err := client.Attest(context.Background(), []byte("test"), true)
	if err != nil {
		t.Fatal(err)
	}

	if len(resp.BoottimeGpuEvidence) != 0 {
		t.Errorf("expected no boot-time evidence from the simulator, got %d bundles", len(resp.BoottimeGpuEvidence))
	}
	// Same type as AttestGpu's bundles, so one parser serves both methods.
	// This assignment is the assertion: it does not compile otherwise.
	var bundles []dstack.GpuEvidenceBundle = resp.BoottimeGpuEvidence
	bundles = (&dstack.AttestGpuV1Response{}).Bundles
	_ = bundles
}

// Boot-time evidence arrives in the same bundle shape AttestGpu returns, and
// its evidence is hex-decoded to the exact bytes nvattest wrote.
func TestV1AttestBoottimeGpuEvidenceBundles(t *testing.T) {
	evidence := []byte(`{"result_code":0,"claims":[]}`)

	var payload map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/Attest" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("failed to decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"attestation": "deadbeef",
			"boottime_gpu_evidence": []map[string]string{{
				"vendor":   "nvidia",
				"format":   "nvidia-nvattest-boottime-json-v1",
				"evidence": hex.EncodeToString(evidence),
			}},
		})
	}))
	defer server.Close()

	client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
	resp, err := client.Attest(context.Background(), []byte("test"), true)
	if err != nil {
		t.Fatal(err)
	}

	if payload["include_boottime_gpu_evidence"] != true {
		t.Errorf("expected the request to ask for boot-time evidence, got: %v", payload["include_boottime_gpu_evidence"])
	}
	if len(resp.BoottimeGpuEvidence) != 1 {
		t.Fatalf("expected 1 bundle, got %d", len(resp.BoottimeGpuEvidence))
	}

	bundle := resp.BoottimeGpuEvidence[0]
	// The format is what separates this from AttestGpu's on-demand evidence.
	if bundle.Vendor != "nvidia" || bundle.Format != "nvidia-nvattest-boottime-json-v1" {
		t.Errorf("unexpected bundle: %+v", bundle)
	}
	// sha256 of exactly these bytes is what the `gpu-attestation` event commits
	// to, so the decode must be byte-for-byte, not a re-serialized parse.
	if !bytes.Equal(bundle.Evidence, evidence) {
		t.Errorf("expected the exact nvattest bytes, got %q", bundle.Evidence)
	}
}

func TestV1AttestRejectsBadReportDataLengths(t *testing.T) {
	client := dstack.NewDstackClientV1()
	for _, reportData := range [][]byte{nil, {}, bytes.Repeat([]byte("a"), 65)} {
		if _, err := client.Attest(context.Background(), reportData, false); err == nil {
			t.Errorf("expected %d bytes of report data to be rejected", len(reportData))
		}
	}
}

// The simulator has no GPU, so the round trip cannot succeed here. What can be
// pinned is the request encoding and the client-side nonce rule.
func TestV1AttestGpu(t *testing.T) {
	nonce := bytes.Repeat([]byte{0xab}, 32)

	var payload map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/AttestGpu" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("failed to decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"bundles": []map[string]string{{
				"vendor": "nvidia", "format": "nvidia-nras-v1", "evidence": "deadbeef",
			}},
		})
	}))
	defer server.Close()

	client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
	resp, err := client.AttestGpu(context.Background(), nonce)
	if err != nil {
		t.Fatal(err)
	}

	// Passed through verbatim, so a caller can compare it against eat_nonce.
	if payload["nonce"] != "abababababababababababababababababababababababababababababababab" {
		t.Errorf("nonce was not forwarded verbatim, got: %v", payload["nonce"])
	}
	if len(resp.Bundles) != 1 {
		t.Fatalf("expected 1 bundle, got %d", len(resp.Bundles))
	}
	if resp.Bundles[0].Vendor != "nvidia" || resp.Bundles[0].Format != "nvidia-nras-v1" {
		t.Errorf("unexpected bundle: %+v", resp.Bundles[0])
	}
	if !bytes.Equal(resp.Bundles[0].Evidence, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Errorf("expected hex-decoded evidence, got %x", resp.Bundles[0].Evidence)
	}
}

func TestV1AttestGpuRejectsWrongNonceLength(t *testing.T) {
	client := dstack.NewDstackClientV1()
	for _, nonce := range [][]byte{nil, bytes.Repeat([]byte{1}, 31), bytes.Repeat([]byte{1}, 33)} {
		if _, err := client.AttestGpu(context.Background(), nonce); err == nil {
			t.Errorf("expected a %d-byte nonce to be rejected", len(nonce))
		}
	}
}

func TestV1Info(t *testing.T) {
	client := dstack.NewDstackClientV1()
	resp, err := client.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(resp.AppID) == 0 {
		t.Error("expected app_id to not be empty")
	}
	if len(resp.InstanceID) == 0 {
		t.Error("expected instance_id to not be empty")
	}
	if resp.AppName == "" {
		t.Error("expected app_name to not be empty")
	}
	if len(resp.DeviceID) != 32 {
		t.Errorf("expected a 32-byte device_id, got %d", len(resp.DeviceID))
	}
	if len(resp.ComposeHash) != 32 {
		t.Errorf("expected a 32-byte compose_hash, got %d", len(resp.ComposeHash))
	}
	if len(resp.MrAggregated) != 32 {
		t.Errorf("expected a 32-byte mr_aggregated, got %d", len(resp.MrAggregated))
	}
	if len(resp.OsImageHash) != 32 {
		t.Errorf("expected a 32-byte os_image_hash, got %d", len(resp.OsImageHash))
	}

	// The document fields are served directly, not nested in a JSON string.
	var appCompose map[string]interface{}
	if err := json.Unmarshal([]byte(resp.AppCompose), &appCompose); err != nil {
		t.Errorf("expected app_compose to be a JSON document: %v", err)
	}
	var vmConfig map[string]interface{}
	if err := json.Unmarshal([]byte(resp.VmConfig), &vmConfig); err != nil {
		t.Errorf("expected vm_config to be a JSON document: %v", err)
	}
	var keyProviderInfo map[string]interface{}
	if err := json.Unmarshal([]byte(resp.KeyProviderInfo), &keyProviderInfo); err != nil {
		t.Errorf("expected key_provider_info to be a JSON document: %v", err)
	}
}

func TestV1IssueCert(t *testing.T) {
	client := dstack.NewDstackClientV1()
	resp, err := client.IssueCert(
		context.Background(),
		dstack.WithCertSubject("test-subject"),
		dstack.WithCertAltNames([]string{"localhost"}),
		dstack.WithCertUsageServerAuth(true),
		dstack.WithCertUsageClientAuth(true),
	)
	if err != nil {
		t.Fatal(err)
	}

	if resp.Key == "" {
		t.Error("expected key to not be empty")
	}
	if len(resp.CertificateChain) == 0 {
		t.Fatal("expected certificate chain to not be empty")
	}

	cert, err := parseCertificate(resp.CertificateChain[0])
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}
	if !strings.Contains(cert.Subject.String(), "test-subject") {
		t.Errorf("expected subject to contain 'test-subject', got %s", cert.Subject.String())
	}
	if len(cert.DNSNames) < 1 || cert.DNSNames[0] != "localhost" {
		t.Errorf("expected DNS name 'localhost', got %v", cert.DNSNames)
	}

	hasServerAuth := false
	hasClientAuth := false
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			hasServerAuth = true
		}
		if usage == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
		}
	}
	if !hasServerAuth {
		t.Error("expected ExtKeyUsageServerAuth to be set")
	}
	if !hasClientAuth {
		t.Error("expected ExtKeyUsageClientAuth to be set")
	}
}

// The key is generated per call and is not derived from the app identity, so
// two identical requests must not return the same key.
func TestV1IssueCertKeyIsFreshPerCall(t *testing.T) {
	client := dstack.NewDstackClientV1()
	ctx := context.Background()

	first, err := client.IssueCert(ctx, dstack.WithCertSubject("same"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.IssueCert(ctx, dstack.WithCertSubject("same"))
	if err != nil {
		t.Fatal(err)
	}
	if first.Key == second.Key {
		t.Error("expected IssueCert to generate a fresh key on every call")
	}
}

// The v1 default is usage_server_auth: true, the same as the Rust, Python and
// JS v1 clients -- a certificate the caller cannot serve with is useless to most
// of them. The default is only observable on the wire, so assert it there, and
// assert the opt-out reaches the wire too.
func TestV1IssueCertDefaultsToServerAuth(t *testing.T) {
	var payload map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("failed to decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"key":"","certificate_chain":[]}`))
	}))
	defer server.Close()

	client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
	ctx := context.Background()

	if _, err := client.IssueCert(ctx); err != nil {
		t.Fatal(err)
	}
	if payload["usage_server_auth"] != true {
		t.Errorf("expected usage_server_auth to default to true, got: %v", payload["usage_server_auth"])
	}

	if _, err := client.IssueCert(ctx, dstack.WithCertUsageServerAuth(false)); err != nil {
		t.Fatal(err)
	}
	if payload["usage_server_auth"] != false {
		t.Errorf("expected WithCertUsageServerAuth(false) to opt out, got: %v", payload["usage_server_auth"])
	}
}

// v0 sent usage_server_auth: false when the caller said nothing, and that is
// what the released 0.5.x Go SDK did. The frozen surface keeps it, so the two
// defaults differ on purpose rather than by oversight.
func TestV0GetTlsKeyKeepsTheReleasedServerAuthDefault(t *testing.T) {
	var payload map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("failed to decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"key":"","certificate_chain":[]}`))
	}))
	defer server.Close()

	client := dstack.NewDstackClientV0(dstack.WithEndpoint(server.URL))
	if _, err := client.GetTlsKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if payload["usage_server_auth"] != false {
		t.Errorf("expected the frozen surface to keep sending false, got: %v", payload["usage_server_auth"])
	}
}

// Version selection is by URL path alone: every v1 method must post under /v1.
func TestV1MethodsPostUnderTheV1Prefix(t *testing.T) {
	paths := make(chan string, 1)
	// One minimal valid body per method. A single body for all of them used to
	// work because every required field decoded to empty without complaint,
	// which is exactly the leniency this surface no longer has.
	bodies := map[string]string{
		"/v1/IssueCert": `{"key":"-----BEGIN----","certificate_chain":[]}`,
		"/v1/GetKey":    `{"key":"aa","public_key":"bb","signature_chain":[]}`,
		"/v1/GetSecret": `{"secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","root_epoch":0,"app_epoch":0}`,
		"/v1/Attest":    `{"attestation":"cc"}`,
		"/v1/AttestGpu": `{"bundles":[]}`,
		"/v1/Info": `{"app_id":"11","compose_hash":"22","instance_id":"33",` +
			`"device_id":"44"}`,
		"/v1/Version": `{"version":"0.6.0","rev":"deadbeef"}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		body, ok := bodies[r.URL.Path]
		if !ok {
			body = `{}`
		}
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
	ctx := context.Background()

	calls := []struct {
		want string
		call func() error
	}{
		{"/v1/IssueCert", func() error { _, err := client.IssueCert(ctx); return err }},
		{"/v1/GetKey", func() error { _, err := client.GetKey(ctx, "d", "ed25519"); return err }},
		{"/v1/GetSecret", func() error { _, err := client.GetSecret(ctx, "d", 16); return err }},
		{"/v1/Attest", func() error { _, err := client.Attest(ctx, []byte("x"), false); return err }},
		{"/v1/AttestGpu", func() error {
			_, err := client.AttestGpu(ctx, bytes.Repeat([]byte{0}, 32))
			return err
		}},
		{"/v1/Info", func() error { _, err := client.Info(ctx); return err }},
		{"/v1/Version", func() error { _, err := client.Version(ctx); return err }},
	}

	for _, c := range calls {
		if err := c.call(); err != nil {
			t.Fatalf("%s: %v", c.want, err)
		}
		if got := <-paths; got != c.want {
			t.Errorf("expected %s, got %s", c.want, got)
		}
	}
}

// The unsuffixed names are v1. The assignments below are half the assertion --
// they do not compile if DstackClient is anything else -- and the round trip is
// the other half: the default constructor must actually post under /v1.
func TestUnsuffixedClientIsV1(t *testing.T) {
	var _ *dstack.DstackClientV1 = (*dstack.DstackClient)(nil)

	path := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"0.6.0","rev":"test"}`))
	}))
	defer server.Close()

	client := dstack.NewDstackClient(dstack.WithEndpoint(server.URL))
	if _, err := client.Version(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := <-path; got != "/v1/Version" {
		t.Errorf("expected the default client to speak v1, got %s", got)
	}
}

// An agent that predates v1 has no /v1 mount, so it answers with a plain 404
// rather than a prpc error. The client surfaces that rather than masking it.
func TestV1AgainstAnAgentWithoutV1(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "404 Not Found", http.StatusNotFound)
	}))
	defer server.Close()

	client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
	_, err := client.Version(context.Background())
	if err == nil {
		t.Fatal("expected a 404 from an agent without a v1 mount to be an error")
	}
	if !strings.Contains(err.Error(), "404") {
		t.Errorf("expected the status to be reported, got: %v", err)
	}
}

// A response that omits a required `bytes` field, or nulls it, is malformed --
// not a valid answer whose value happens to be empty.
//
// Decoding into a string made these indistinguishable: absent and null both
// became "", "" hex-decodes to empty bytes, and the error was nil. A caller
// then read an empty private key, or an empty app_id, as the agent's answer.
// Rust, Python and JavaScript all refuse these bodies.
func TestV1RejectsAbsentAndNullFields(t *testing.T) {
	cases := []struct {
		name string
		body string
		call func(ctx context.Context, c *dstack.DstackClientV1) error
		want string
	}{
		{
			"key absent",
			`{"public_key":"bb","signature_chain":[]}`,
			func(ctx context.Context, c *dstack.DstackClientV1) error {
				_, err := c.GetKey(ctx, "d", "ed25519")
				return err
			},
			"key",
		},
		{
			"key null",
			`{"key":null,"public_key":"bb","signature_chain":[]}`,
			func(ctx context.Context, c *dstack.DstackClientV1) error {
				_, err := c.GetKey(ctx, "d", "ed25519")
				return err
			},
			"key",
		},
		{
			"signature_chain absent",
			`{"key":"aa","public_key":"bb"}`,
			func(ctx context.Context, c *dstack.DstackClientV1) error {
				_, err := c.GetKey(ctx, "d", "ed25519")
				return err
			},
			"signature_chain",
		},
		{
			"signature_chain null element",
			`{"key":"aa","public_key":"bb","signature_chain":["aabb",null]}`,
			func(ctx context.Context, c *dstack.DstackClientV1) error {
				_, err := c.GetKey(ctx, "d", "ed25519")
				return err
			},
			"signature chain element 1",
		},
		{
			"attestation absent",
			`{}`,
			func(ctx context.Context, c *dstack.DstackClientV1) error {
				_, err := c.Attest(ctx, []byte("x"), false)
				return err
			},
			"attestation",
		},
		{
			// The whole answer of the call, so absence is malformed rather
			// than a host with no GPUs.
			"bundles absent",
			`{}`,
			func(ctx context.Context, c *dstack.DstackClientV1) error {
				_, err := c.AttestGpu(ctx, bytes.Repeat([]byte{0}, 32))
				return err
			},
			"bundles",
		},
		{
			"app_id absent",
			`{"compose_hash":"22","instance_id":"33","device_id":"44"}`,
			func(ctx context.Context, c *dstack.DstackClientV1) error {
				_, err := c.Info(ctx)
				return err
			},
			"app_id",
		},
		{
			// Absent is the empty default for this one; an explicit null is a
			// value the agent did not send.
			"os_image_hash null",
			`{"app_id":"11","compose_hash":"22","instance_id":"33","device_id":"44","os_image_hash":null}`,
			func(ctx context.Context, c *dstack.DstackClientV1) error {
				_, err := c.Info(ctx)
				return err
			},
			"os_image_hash",
		},
		{
			// A bundle's vendor is what a caller switches on to pick a
			// verifier, so an absent one routes evidence nowhere.
			"bundle vendor absent",
			`{"bundles":[{"format":"f","evidence":"aa"}]}`,
			func(ctx context.Context, c *dstack.DstackClientV1) error {
				_, err := c.AttestGpu(ctx, bytes.Repeat([]byte{0}, 32))
				return err
			},
			"vendor of bundles element 0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			client := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL))
			err := tc.call(context.Background(), client)
			if err == nil {
				t.Fatalf("expected an error naming %s, got none", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("expected the error to name %s, got: %v", tc.want, err)
			}
		})
	}
}

// An absent optional field is the empty default, not an error: a degraded Info
// stays readable, and neither field means anything unattested anyway.
func TestV1ReadsAbsentOptionalBytesAsEmpty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"app_id":"11","compose_hash":"22",` +
			`"instance_id":"33","device_id":"44"}`))
	}))
	defer server.Close()

	info, err := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL)).Info(context.Background())
	if err != nil {
		t.Fatalf("an older agent's Info should still parse: %v", err)
	}
	if len(info.OsImageHash) != 0 || len(info.MrAggregated) != 0 {
		t.Errorf("expected empty bytes, got %x and %x", info.OsImageHash, info.MrAggregated)
	}
}

// An error body arriving with a 200 is an error, not an empty answer.
//
// The transport rejects a non-2xx status, which left this shape: the agent's
// own message where the answer should be. Every required field is then absent,
// and before this the call returned a zero-length private key and a nil error.
func TestV1SurfacesAnErrorBodySentWith200(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer server.Close()

	_, err := dstack.NewDstackClientV1(dstack.WithEndpoint(server.URL)).GetKey(
		context.Background(), "d", "ed25519")
	if err == nil {
		t.Fatal("expected the agent's error to surface, got none")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Errorf("expected the agent's own words, got: %v", err)
	}
}
