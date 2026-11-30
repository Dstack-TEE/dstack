// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

package dstack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// KeyProviderKind represents the key provider type
type KeyProviderKind string

const (
	KeyProviderNone    KeyProviderKind = "none"
	KeyProviderKMS     KeyProviderKind = "kms"
	KeyProviderLocal   KeyProviderKind = "local"
	KeyProviderTPM     KeyProviderKind = "tpm"
	KeyProviderSevSnp  KeyProviderKind = "sev-snp"
	KeyProviderTdxSeal KeyProviderKind = "tdx-seal"
)

// DockerConfig represents Docker configuration
type DockerConfig struct {
	Registry string                 `json:"registry,omitempty"`
	Username string                 `json:"username,omitempty"`
	TokenKey string                 `json:"token_key,omitempty"`
	Extra    map[string]interface{} `json:"-"`
}

// RequirementPlatform represents an allowed guest attestation platform.
type RequirementPlatform string

const (
	RequirementPlatformTdx       RequirementPlatform = "dstack-tdx"
	RequirementPlatformGcpTdx    RequirementPlatform = "dstack-gcp-tdx"
	RequirementPlatformAmdSevSnp RequirementPlatform = "dstack-amd-sev-snp"
	RequirementPlatformNitro     RequirementPlatform = "dstack-nitro-enclave"
)

// GpuPolicy is the application GPU policy applied before key provisioning.
type GpuPolicy struct {
	AttestGpu         *bool   `json:"attest_gpu,omitempty"`
	Rego              *string `json:"rego,omitempty"`
	AllowDevtools     *bool   `json:"allow_devtools,omitempty"`
	AllowDebug        *bool   `json:"allow_debug,omitempty"`
	AllowInsecureBoot *bool   `json:"allow_insecure_boot,omitempty"`

	// Extra carries fields this SDK does not know; see AppCompose.Extra.
	Extra map[string]interface{} `json:"-"`
}

// Requirements represents guest-side requirements.
type Requirements struct {
	Platforms            *[]RequirementPlatform `json:"platforms,omitempty"`
	TdxMeasureAcpiTables *bool                  `json:"tdx_measure_acpi_tables,omitempty"`
	LaunchTokenHash      string                 `json:"launch_token_hash,omitempty"`

	// HealthCheck opts into gateway health gating. `omitempty` is the point:
	// the guest's Rust types skip a false `health_check`, so an app that opts
	// out has to hash exactly as it did before this field existed.
	HealthCheck bool `json:"health_check,omitempty"`
	// HealthStatusFile is a pointer because `omitempty` on a string cannot tell
	// an absent field from an empty one, and Rust, Python and JS all can.
	// Re-hashing an app-compose that carries `"health_status_file": ""` would
	// otherwise yield a different digest here than in the other SDKs -- and
	// that digest is what gets whitelisted on chain. TdxMeasureAcpiTables is a
	// pointer for the same reason.
	HealthStatusFile *string `json:"health_status_file,omitempty"`

	// EphemeralDataDisk formats the data disk on every boot. Like HealthCheck,
	// a false value must stay out of the manifest.
	EphemeralDataDisk bool `json:"ephemeral_data_disk,omitempty"`
	// UnsafeAllowDiskMigration lets the guest re-key a data disk left at older
	// key epochs. Like HealthCheck, a false value must stay out of the manifest.
	UnsafeAllowDiskMigration bool `json:"unsafe_allow_disk_migration,omitempty"`

	GpuPolicy *GpuPolicy `json:"gpu_policy,omitempty"`

	// Extra carries fields this SDK does not know; see AppCompose.Extra.
	Extra map[string]interface{} `json:"-"`
}

// PortAttrs is the per-port policy the gateway applies.
// After decoding, an absent port remains omitted while Port is zero; assigning
// zero cannot mark that field as present.
type PortAttrs struct {
	missing map[string]bool
	Port    uint16                 `json:"port"`
	Pp      bool                   `json:"pp,omitempty"`
	Extra   map[string]interface{} `json:"-"`
}

// PortPolicy is the per-port policy consumed by the gateway.
type PortPolicy struct {
	Ports        []PortAttrs            `json:"ports,omitzero"`
	RestrictMode bool                   `json:"restrict_mode,omitempty"`
	Extra        map[string]interface{} `json:"-"`
}

// VerityVolume is a read-only, dm-verity-protected volume pre-seeded into the CVM.
// After decoding, absent source, verity_root and target fields remain omitted
// while their values are empty; assigning an empty string cannot mark them present.
type VerityVolume struct {
	missing map[string]bool
	Source  string `json:"source"`
	// VerityRoot is the dm-verity root hash, hex encoded.
	VerityRoot string                 `json:"verity_root"`
	Target     string                 `json:"target"`
	Extra      map[string]interface{} `json:"-"`
}

// InitScripts holds scripts and records whether the input was a single string.
// Its zero value marshals as an empty array.
type InitScripts struct {
	Scripts    []string
	StringForm bool
}

func (s *InitScripts) UnmarshalJSON(data []byte) error {
	var single string
	if len(data) > 0 && data[0] == '"' {
		if err := json.Unmarshal(data, &single); err != nil {
			return err
		}
		*s = InitScripts{Scripts: []string{single}, StringForm: true}
		return nil
	}
	var scripts []string
	if err := json.Unmarshal(data, &scripts); err != nil {
		return err
	}
	*s = InitScripts{Scripts: scripts}
	return nil
}

func (s InitScripts) MarshalJSON() ([]byte, error) {
	if s.StringForm {
		if len(s.Scripts) != 1 {
			return nil, fmt.Errorf("string form requires exactly one init script")
		}
		return json.Marshal(s.Scripts[0])
	}
	if s.Scripts == nil {
		return []byte("[]"), nil
	}
	return json.Marshal(s.Scripts)
}

// SwapSize holds either a JSON number or a human-readable size string.
// Its zero value marshals as the number 0.
type SwapSize struct {
	Number json.Number
	String *string
}

func (s *SwapSize) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var value string
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		*s = SwapSize{String: &value}
		return nil
	}
	var value json.Number
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*s = SwapSize{Number: value}
	return nil
}

func (s SwapSize) MarshalJSON() ([]byte, error) {
	if s.String != nil {
		return json.Marshal(*s.String)
	}
	return json.Marshal(s.Number)
}

// AppCompose represents the application composition structure
type AppCompose struct {
	decoded                 bool
	runnerPresent           bool
	ManifestVersion         interface{}     `json:"manifest_version,omitempty"`
	Name                    string          `json:"name,omitempty"`
	Features                []string        `json:"features,omitzero"` // Deprecated
	Runner                  string          `json:"runner"`
	Snapshotter             string          `json:"snapshotter,omitempty"`
	DockerComposeFile       string          `json:"docker_compose_file,omitempty"`
	DockerConfig            *DockerConfig   `json:"docker_config,omitempty"`
	PublicLogs              *bool           `json:"public_logs,omitempty"`
	PublicSysinfo           *bool           `json:"public_sysinfo,omitempty"`
	PublicTcbinfo           *bool           `json:"public_tcbinfo,omitempty"`
	KmsEnabled              *bool           `json:"kms_enabled,omitempty"`
	GatewayEnabled          *bool           `json:"gateway_enabled,omitempty"`
	TproxyEnabled           *bool           `json:"tproxy_enabled,omitempty"` // For backward compatibility
	LocalKeyProviderEnabled *bool           `json:"local_key_provider_enabled,omitempty"`
	KeyProvider             KeyProviderKind `json:"key_provider,omitempty"`
	KeyProviderID           string          `json:"key_provider_id,omitempty"` // hex string
	AllowedEnvs             []string        `json:"allowed_envs,omitzero"`
	NoInstanceID            *bool           `json:"no_instance_id,omitempty"`
	SecureTime              *bool           `json:"secure_time,omitempty"`
	Requirements            *Requirements   `json:"requirements,omitempty"`
	InitScript              *InitScripts    `json:"init_script,omitempty"`
	StorageFs               string          `json:"storage_fs,omitempty"`
	StorageDiscard          *bool           `json:"storage_discard,omitempty"`
	// SwapSize accepts a number or a human size string, e.g. "2G".
	SwapSize        *SwapSize      `json:"swap_size,omitempty"`
	EventLogVersion *uint32        `json:"event_log_version,omitempty"`
	PortPolicy      *PortPolicy    `json:"port_policy,omitempty"`
	VerityVolumes   []VerityVolume `json:"verity_volumes,omitzero"`
	BashScript      string         `json:"bash_script,omitempty"`       // Legacy
	PreLaunchScript string         `json:"pre_launch_script,omitempty"` // Legacy

	// Extra carries fields this SDK does not have a typed name for.
	//
	// A closed struct silently drops what it does not know, and the value this
	// package computes is a compose hash that gets whitelisted on chain -- so a
	// dropped field means the digest describes an app-compose that is not the
	// one being deployed, with nothing anywhere to notice. Unmarshalling puts
	// unrecognised keys here and marshalling puts them back, so a guest that
	// gains a field before this SDK does still hashes correctly.
	//
	// Keys that collide with a declared field are ignored on marshal; the typed
	// field wins.
	Extra map[string]interface{} `json:"-"`
}

// preprocessAppCompose removes conflicting fields based on runner type
func preprocessAppCompose(appCompose AppCompose) AppCompose {
	if appCompose.Extra != nil {
		extra := make(map[string]interface{}, len(appCompose.Extra))
		for key, value := range appCompose.Extra {
			extra[key] = value
		}
		appCompose.Extra = extra
	}
	if appCompose.Runner == "bash" {
		appCompose.DockerComposeFile = ""
		delete(appCompose.Extra, "docker_compose_file")
	} else if appCompose.Runner == "docker-compose" || appCompose.Runner == "nerdctl-compose" {
		appCompose.BashScript = ""
		delete(appCompose.Extra, "bash_script")
	}

	if value, ok := appCompose.Extra["pre_launch_script"]; ok && (value == nil || value == "") {
		delete(appCompose.Extra, "pre_launch_script")
	}

	return appCompose
}

// sortKeys recursively sorts all object keys for deterministic JSON output
func sortKeys(v interface{}) interface{} {
	switch value := v.(type) {
	case map[string]interface{}:
		result := make(map[string]interface{})
		keys := make([]string, 0, len(value))
		for k := range value {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			result[k] = sortKeys(value[k])
		}
		return result
	case []interface{}:
		result := make([]interface{}, len(value))
		for i, item := range value {
			result[i] = sortKeys(item)
		}
		return result
	default:
		return value
	}
}

// toDeterministicJSON converts the structure to deterministic JSON
//
// HTML escaping is off. `json.Marshal` would write `x && y` as
// `x \u0026\u0026 y`, which is valid JSON and a different byte string -- so a
// `&&` in a compose file silently gave Go a digest that Rust, Python and JS
// never produce, on the value that gets whitelisted on chain.
func toDeterministicJSON(v interface{}) (string, error) {
	sorted := sortKeys(v)
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(sorted); err != nil {
		return "", err
	}
	// Encode appends a newline that Marshal does not.
	return unescapeLineSeparators(strings.TrimSuffix(buf.String(), "\n")), nil
}

// unescapeLineSeparators undoes the one escape SetEscapeHTML(false) leaves on:
// encoding/json always writes U+2028 and U+2029 as `\u2028` and `\u2029`, which
// Rust, Python and JS write raw. It walks escape pairs so that an escaped
// backslash followed by the text `u2028` is left alone.
func unescapeLineSeparators(s string) string {
	if !strings.Contains(s, `\u202`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case strings.HasPrefix(s[i:], `\u2028`):
			b.WriteRune('\u2028')
			i += 5
		case strings.HasPrefix(s[i:], `\u2029`):
			b.WriteRune('\u2029')
			i += 5
		case s[i] == '\\':
			b.WriteString(s[i : i+2])
			i++
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// GetComposeHash computes the SHA256 hash of the application composition.
// This is not a Rust round-trip: input presence and form are preserved, without
// adding Rust defaults; empty arrays remain arrays and init_script retains its
// input form. The hash matches the deployed hash only if those exact bytes are
// deployed. Numeric swap_size values above 2^53 can lose precision in Go and
// JavaScript; Python serializes floating-point 2.0 as 2.0 rather than 2.
func GetComposeHash(appCompose AppCompose, normalize ...bool) (string, error) {
	shouldNormalize := len(normalize) > 0 && normalize[0]

	if shouldNormalize {
		appCompose = preprocessAppCompose(appCompose)
	}

	// Convert to generic map for sorting
	jsonBytes, err := json.Marshal(appCompose)
	if err != nil {
		return "", err
	}

	var genericMap interface{}
	if err := json.Unmarshal(jsonBytes, &genericMap); err != nil {
		return "", err
	}

	manifestStr, err := toDeterministicJSON(genericMap)
	if err != nil {
		return "", err
	}

	hash := sha256.Sum256([]byte(manifestStr))
	return hex.EncodeToString(hash[:]), nil
}

// marshalWithExtra merges a struct's declared fields with its Extra map.
//
// `inner` is a type alias to avoid recursing into the custom MarshalJSON.
func marshalWithExtra(declared interface{}, extra map[string]interface{}) ([]byte, error) {
	encoded, err := json.Marshal(declared)
	if err != nil {
		return nil, err
	}
	if len(extra) == 0 {
		return encoded, nil
	}
	merged := map[string]interface{}{}
	if err := json.Unmarshal(encoded, &merged); err != nil {
		return nil, err
	}
	for key, value := range extra {
		if _, present := merged[key]; present {
			field := reflect.ValueOf(declared)
			for field.Kind() == reflect.Ptr {
				field = field.Elem()
			}
			claimed := value != nil
			for i := 0; !claimed && i < field.NumField(); i++ {
				name := strings.Split(field.Type().Field(i).Tag.Get("json"), ",")[0]
				claimed = name == key && !field.Field(i).IsZero()
			}
			if claimed {
				continue
			}
		}
		merged[key] = value
	}
	return json.Marshal(merged)
}

// unmarshalWithExtra fills `declared` and collects everything it did not claim.
func unmarshalWithExtra(data []byte, declared interface{}, known map[string]struct{}) (map[string]interface{}, error) {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return nil, err
	}
	// encoding/json also matches struct tags case-insensitively. Only exact
	// wire names belong to the typed object; everything else is an Extra.
	typed := make(map[string]json.RawMessage)
	for key, raw := range all {
		if _, ok := known[key]; ok {
			typed[key] = raw
		}
	}
	filtered, err := json.Marshal(typed)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(filtered, declared); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(declared)
	if err != nil {
		return nil, err
	}
	var emitted map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &emitted); err != nil {
		return nil, err
	}
	var extra map[string]interface{}
	for key, raw := range all {
		if _, present := emitted[key]; present && string(raw) != "null" {
			continue
		}
		var value interface{}
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, err
		}
		if extra == nil {
			extra = map[string]interface{}{}
		}
		extra[key] = value
	}
	return extra, nil
}

func jsonFieldNames(v interface{}) map[string]struct{} {
	names := map[string]struct{}{}
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name != "" {
			names[name] = struct{}{}
		}
	}
	return names
}

func missingFields(data []byte, names ...string) map[string]bool {
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(data, &fields)
	missing := make(map[string]bool)
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			missing[name] = true
		}
	}
	return missing
}

func omitMissing(data []byte, missing map[string]bool) ([]byte, error) {
	if len(missing) == 0 {
		return data, nil
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	for name := range missing {
		if fields[name] == "" || fields[name] == float64(0) {
			delete(fields, name)
		}
	}
	return json.Marshal(fields)
}

func (d DockerConfig) MarshalJSON() ([]byte, error) {
	type inner DockerConfig
	return marshalWithExtra(inner(d), d.Extra)
}
func (d *DockerConfig) UnmarshalJSON(data []byte) error {
	type inner DockerConfig
	var v inner
	extra, err := unmarshalWithExtra(data, &v, jsonFieldNames(DockerConfig{}))
	if err != nil {
		return err
	}
	*d = DockerConfig(v)
	d.Extra = extra
	return nil
}
func (p PortPolicy) MarshalJSON() ([]byte, error) {
	type inner PortPolicy
	return marshalWithExtra(inner(p), p.Extra)
}
func (p *PortPolicy) UnmarshalJSON(data []byte) error {
	type inner PortPolicy
	var v inner
	extra, err := unmarshalWithExtra(data, &v, jsonFieldNames(PortPolicy{}))
	if err != nil {
		return err
	}
	*p = PortPolicy(v)
	p.Extra = extra
	return nil
}
func (p PortAttrs) MarshalJSON() ([]byte, error) {
	type inner PortAttrs
	data, err := marshalWithExtra(inner(p), p.Extra)
	if err != nil {
		return nil, err
	}
	return omitMissing(data, p.missing)
}
func (p *PortAttrs) UnmarshalJSON(data []byte) error {
	type inner PortAttrs
	var v inner
	extra, err := unmarshalWithExtra(data, &v, jsonFieldNames(PortAttrs{}))
	if err != nil {
		return err
	}
	*p = PortAttrs(v)
	p.missing = missingFields(data, "port")
	p.Extra = extra
	return nil
}
func (v VerityVolume) MarshalJSON() ([]byte, error) {
	type inner VerityVolume
	data, err := marshalWithExtra(inner(v), v.Extra)
	if err != nil {
		return nil, err
	}
	return omitMissing(data, v.missing)
}
func (v *VerityVolume) UnmarshalJSON(data []byte) error {
	type inner VerityVolume
	var x inner
	extra, err := unmarshalWithExtra(data, &x, jsonFieldNames(VerityVolume{}))
	if err != nil {
		return err
	}
	*v = VerityVolume(x)
	v.missing = missingFields(data, "source", "verity_root", "target")
	v.Extra = extra
	return nil
}

// MarshalJSON writes the declared fields plus anything in Extra.
func (a AppCompose) MarshalJSON() ([]byte, error) {
	type inner AppCompose
	data, err := marshalWithExtra(inner(a), a.Extra)
	if err != nil || !a.decoded || a.runnerPresent || a.Runner != "" {
		return data, err
	}
	var values map[string]interface{}
	if err := json.Unmarshal(data, &values); err != nil {
		return nil, err
	}
	delete(values, "runner")
	return json.Marshal(values)
}

// UnmarshalJSON fills the declared fields and keeps the rest in Extra.
func (a *AppCompose) UnmarshalJSON(data []byte) error {
	type inner AppCompose
	var decoded inner
	extra, err := unmarshalWithExtra(data, &decoded, jsonFieldNames(AppCompose{}))
	if err != nil {
		return err
	}
	*a = AppCompose(decoded)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, key := range []string{"snapshotter", "requirements", "init_script"} {
		if value, ok := extra[key]; ok && value == nil {
			delete(extra, key)
		}
	}
	a.decoded = true
	_, a.runnerPresent = fields["runner"]
	a.Extra = extra
	return nil
}

// MarshalJSON writes the declared fields plus anything in Extra.
func (r Requirements) MarshalJSON() ([]byte, error) {
	type inner Requirements
	return marshalWithExtra(inner(r), r.Extra)
}

// UnmarshalJSON fills the declared fields and keeps the rest in Extra.
func (r *Requirements) UnmarshalJSON(data []byte) error {
	type inner Requirements
	var decoded inner
	extra, err := unmarshalWithExtra(data, &decoded, jsonFieldNames(Requirements{}))
	if err != nil {
		return err
	}
	for _, key := range []string{"platforms", "tdx_measure_acpi_tables", "launch_token_hash", "health_status_file"} {
		if value, ok := extra[key]; ok && value == nil {
			delete(extra, key)
		}
	}
	for _, key := range []string{"health_check", "ephemeral_data_disk", "unsafe_allow_disk_migration"} {
		if value, ok := extra[key]; ok && value == false {
			delete(extra, key)
		}
	}
	*r = Requirements(decoded)
	r.Extra = extra
	return nil
}

// MarshalJSON writes the declared fields plus anything in Extra.
func (g GpuPolicy) MarshalJSON() ([]byte, error) {
	type inner GpuPolicy
	return marshalWithExtra(inner(g), g.Extra)
}

// UnmarshalJSON fills the declared fields and keeps the rest in Extra.
func (g *GpuPolicy) UnmarshalJSON(data []byte) error {
	type inner GpuPolicy
	var decoded inner
	extra, err := unmarshalWithExtra(data, &decoded, jsonFieldNames(GpuPolicy{}))
	if err != nil {
		return err
	}
	if value, ok := extra["rego"]; ok && value == nil {
		delete(extra, "rego")
	}
	*g = GpuPolicy(decoded)
	g.Extra = extra
	return nil
}
