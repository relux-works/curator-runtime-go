package extplugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/harnessapi"
	"github.com/relux-works/curator-runtime-go/pkg/harnessregistry"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"github.com/relux-works/curator-runtime-go/pkg/vendorplugin"
)

const (
	// DefaultSystemConfigPath is the canonical B10 root-owned system policy file.
	DefaultSystemConfigPath = "/etc/curator/config.json"

	maxVendorPlugins    = 32
	maxHarnessPlugins   = 32
	maxPluginBindings   = 32
	maxPluginEntryLen   = 16 * 1024
	maxConfigJSONTokens = 524_288
)

// PluginsConfig mirrors the closed top-level "plugins" object in config.json.
type PluginsConfig struct {
	Vendors   map[string]VendorPluginEntry  `json:"vendors,omitempty"`
	Harnesses map[string]HarnessPluginEntry `json:"harnesses,omitempty"`
	Bindings  map[string]PluginBindingEntry `json:"bindings,omitempty"`
}

// VendorPluginEntry registers one external curator-vendor-plugin/v1 executable.
type VendorPluginEntry struct {
	Binary           string         `json:"binary"`
	SHA256           string         `json:"sha256"`
	Enabled          *bool          `json:"enabled,omitempty"`
	TimeoutSeconds   *int           `json:"timeout_seconds,omitempty"`
	AllowedHarnesses []string       `json:"allowed_harnesses,omitempty"`
	AllowedAuthEnv   []string       `json:"allowed_auth_env,omitempty"`
	AllowUsageEnv    *bool          `json:"allow_usage_env,omitempty"`
	Config           map[string]any `json:"config,omitempty"`
}

// IsEnabled reports the effective enabled state (default true).
func (e VendorPluginEntry) IsEnabled() bool {
	return e.Enabled == nil || *e.Enabled
}

// EffectiveTimeoutSeconds returns the effective timeout in 1..=60 (default 10).
func (e VendorPluginEntry) EffectiveTimeoutSeconds() int {
	if e.TimeoutSeconds == nil {
		return 10
	}
	return *e.TimeoutSeconds
}

// EffectiveAllowUsageEnv reports whether usage may receive authorized secret env (default false).
func (e VendorPluginEntry) EffectiveAllowUsageEnv() bool {
	return e.AllowUsageEnv != nil && *e.AllowUsageEnv
}

// HarnessPluginEntry registers one external curator-harness-plugin/v1 executable.
type HarnessPluginEntry struct {
	Binary                   string         `json:"binary"`
	SHA256                   string         `json:"sha256"`
	Enabled                  *bool          `json:"enabled,omitempty"`
	TimeoutSeconds           *int           `json:"timeout_seconds,omitempty"`
	AllowedVendors           []string       `json:"allowed_vendors,omitempty"`
	AllowedCredentialTargets []string       `json:"allowed_credential_targets,omitempty"`
	Config                   map[string]any `json:"config,omitempty"`
}

// IsEnabled reports the effective enabled state (default true).
func (e HarnessPluginEntry) IsEnabled() bool {
	return e.Enabled == nil || *e.Enabled
}

// EffectiveTimeoutSeconds returns the effective timeout in 1..=60 (default 10).
func (e HarnessPluginEntry) EffectiveTimeoutSeconds() int {
	if e.TimeoutSeconds == nil {
		return 10
	}
	return *e.TimeoutSeconds
}

// PluginBindingEntry binds a harness (built-in or external) to a default vendor
// and/or exact model-ID vendor overrides.
type PluginBindingEntry struct {
	DefaultVendor string            `json:"default_vendor,omitempty"`
	ModelVendors  map[string]string `json:"model_vendors,omitempty"`
}

// EffectiveRegistry is the authenticated, merged effective plugins registry
// loaded directly from system (/etc/curator/config.json) and user
// (<curator_home>/config.json) files with canonical preimage digest.
type EffectiveRegistry struct {
	CuratorHome   string
	SystemPath    string
	UserPath      string
	Plugins       PluginsConfig
	SystemLocks   []string
	PluginsSHA256 string
}

// DefaultCuratorHome resolves <HOME>/.curator cleanly when no explicit home is supplied.
func DefaultCuratorHome(env []string) string {
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok && k == "CURATOR_HOME" && strings.TrimSpace(v) != "" {
			return filepath.Clean(strings.TrimSpace(v))
		}
	}
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok && k == "HOME" && strings.TrimSpace(v) != "" {
			return filepath.Join(filepath.Clean(strings.TrimSpace(v)), ".curator")
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(filepath.Clean(home), ".curator")
	}
	return ""
}

// LoadEffectiveRegistry executes the single authoritative B10 two-layer
// system+user config load, atomic whole-entry merge, lock enforcement,
// dynamic built-in collision check, post-merge cross-reference check, and
// canonical SHA-256 computation.
//
// Pass systemConfigPath == "" to use DefaultSystemConfigPath.
func LoadEffectiveRegistry(curatorHome, systemConfigPath string) (*EffectiveRegistry, error) {
	return LoadEffectiveRegistryContext(context.Background(), curatorHome, systemConfigPath)
}

// LoadEffectiveRegistryContext executes LoadEffectiveRegistry while checking
// ctx cancellation between preparation stages (SPEC-006 CR-USAGE-006).
func LoadEffectiveRegistryContext(ctx context.Context, curatorHome, systemConfigPath string) (*EffectiveRegistry, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(systemConfigPath) == "" {
		systemConfigPath = DefaultSystemConfigPath
	}
	sysPlugins, sysLocks, err := loadConfigLayerPlugins(systemConfigPath, true)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var userPath string
	var userPlugins PluginsConfig
	if strings.TrimSpace(curatorHome) != "" {
		curatorHome = filepath.Clean(strings.TrimSpace(curatorHome))
		userPath = filepath.Join(curatorHome, "config.json")
		userPlugins, _, err = loadConfigLayerPlugins(userPath, false)
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	merged := mergePluginsConfig(sysPlugins, userPlugins, sysLocks)
	if err := ValidateEffectivePlugins(&merged); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	digest, err := CanonicalPluginsSHA256(&merged)
	if err != nil {
		return nil, err
	}
	return &EffectiveRegistry{
		CuratorHome:   curatorHome,
		SystemPath:    systemConfigPath,
		UserPath:      userPath,
		Plugins:       merged,
		SystemLocks:   sysLocks,
		PluginsSHA256: digest,
	}, nil
}

// VerifyExpectedDigest enforces P0-1 preimage equivalence against Rust's
// computed effective plugins digest.
func (r *EffectiveRegistry) VerifyExpectedDigest(expected string) error {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return nil
	}
	if err := pluginsdk.ValidateSHA256Pin(expected); err != nil {
		return pluginsdk.NewPluginError("config_preimage_changed", "malformed expected_plugins_sha256", "")
	}
	if r.PluginsSHA256 != expected {
		return pluginsdk.NewPluginError("config_preimage_changed", fmt.Sprintf("effective plugins digest drift: expected %s, loaded %s", expected, r.PluginsSHA256), "")
	}
	return nil
}

func loadConfigLayerPlugins(absPath string, system bool) (PluginsConfig, []string, error) {
	raw, exists, err := readTrustedConfigFile(absPath, system)
	if err != nil {
		return PluginsConfig{}, nil, err
	}
	if !exists {
		return PluginsConfig{}, nil, nil
	}
	return parseConfigLayerPlugins(raw, absPath, system)
}

// parseConfigLayerPlugins decodes, normalizes, and shape-validates one config
// layer JSON document (shared by disk loading and two-layer merge tests).
func parseConfigLayerPlugins(raw []byte, absPath string, system bool) (PluginsConfig, []string, error) {
	// Parse strictly rejecting duplicate keys at every nesting depth while sizing
	// the token budget to the 1 MiB disk-config limit (protecting large valid "ui"
	// sections from the 16,384-token subprocess framing cap).
	var top map[string]json.RawMessage
	if err := pluginsdk.DecodeStrictJSONWithTokenLimit(raw, maxConfigFileBytes, maxConfigJSONTokens, &top); err != nil {
		return PluginsConfig{}, nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid config JSON in %q: %v", absPath, err), "")
	}
	var cfg PluginsConfig
	var rawPluginsObj map[string]json.RawMessage
	rawPlugins, hasPlugins := top["plugins"]
	if hasPlugins {
		if err := pluginsdk.DecodeStrictJSONWithTokenLimit(rawPlugins, maxConfigFileBytes, maxConfigJSONTokens, &rawPluginsObj); err != nil {
			return PluginsConfig{}, nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid plugins section in %q: %v", absPath, err), "")
		}
		if err := pluginsdk.DecodeStrictJSONWithTokenLimit(rawPlugins, maxConfigFileBytes, maxConfigJSONTokens, &cfg); err != nil {
			return PluginsConfig{}, nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid plugins section in %q: %v", absPath, err), "")
		}
		if err := normalizePluginsLayer(&cfg); err != nil {
			return PluginsConfig{}, nil, err
		}
		if err := validatePluginsLayerShape(&cfg); err != nil {
			return PluginsConfig{}, nil, err
		}
	}
	var locks []string
	if system {
		if rawLocked, ok := top["locked"]; ok {
			if err := json.Unmarshal(rawLocked, &locks); err != nil {
				return PluginsConfig{}, nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, "invalid system locked array", "")
			}
			seenPluginLocks := map[string]struct{}{}
			for i, l := range locks {
				if l != "plugins" && !strings.HasPrefix(l, "plugins.") {
					continue
				}
				canon, err := validateAndCanonSystemPluginLock(l, hasPlugins, rawPluginsObj, &cfg)
				if err != nil {
					return PluginsConfig{}, nil, err
				}
				if _, dup := seenPluginLocks[canon]; dup {
					return PluginsConfig{}, nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("duplicate canonical system plugin lock %q", canon), "")
				}
				seenPluginLocks[canon] = struct{}{}
				locks[i] = canon
			}
		}
	}
	return cfg, locks, nil
}

func validateAndCanonSystemPluginLock(lock string, hasPlugins bool, rawPluginsObj map[string]json.RawMessage, cfg *PluginsConfig) (string, error) {
	if lock == "plugins" {
		if !hasPlugins {
			return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, "system lock 'plugins' references absent section", "")
		}
		return lock, nil
	}
	if !hasPlugins {
		return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("system lock %q references absent plugins section", lock), "")
	}
	switch lock {
	case "plugins.vendors", "plugins.harnesses", "plugins.bindings":
		sec := strings.TrimPrefix(lock, "plugins.")
		if _, ok := rawPluginsObj[sec]; !ok {
			return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("system lock %q references absent section", lock), "")
		}
		return lock, nil
	}
	if id, ok := strings.CutPrefix(lock, "plugins.vendors."); ok {
		if pluginsdk.ValidatePluginID(id) != nil {
			return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid system plugin vendor lock %q", lock), "")
		}
		if _, exists := cfg.Vendors[id]; !exists {
			return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("system lock %q references absent vendor", lock), "")
		}
		return lock, nil
	}
	if id, ok := strings.CutPrefix(lock, "plugins.harnesses."); ok {
		if pluginsdk.ValidatePluginID(id) != nil {
			return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid system plugin harness lock %q", lock), "")
		}
		if _, exists := cfg.Harnesses[id]; !exists {
			return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("system lock %q references absent harness", lock), "")
		}
		return lock, nil
	}
	if rawH, ok := strings.CutPrefix(lock, "plugins.bindings."); ok {
		if rawH == "" || rawH != strings.TrimSpace(rawH) || rawH != strings.ToLower(rawH) || strings.Contains(rawH, ".") {
			return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid system plugin binding lock %q", lock), "")
		}
		for i := 0; i < len(rawH); i++ {
			c := rawH[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid system plugin binding lock %q", lock), "")
			}
		}
		canonH := CanonicalHarnessKey(rawH)
		if !IsBuiltInHarness(canonH) && pluginsdk.ValidatePluginID(canonH) != nil {
			return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid system plugin binding harness lock %q", lock), "")
		}
		if _, exists := cfg.Bindings[canonH]; !exists {
			return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("system lock %q references absent binding %q", lock, canonH), "")
		}
		return "plugins.bindings." + canonH, nil
	}
	return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("unsupported system plugin lock %q", lock), "")
}

// CanonicalHarnessKey normalizes built-in harness aliases (e.g. codex -> codex_cli,
// claude/claude-code -> claude_code, agy -> antigravity, kimi -> kimi_code) to the
// canonical Curator harness key matching Rust's HarnessRef::canonical().
func CanonicalHarnessKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	canonical := agentic.CanonicalCuratorHarnessID(trimmed)
	for _, ms := range harnessregistry.ManagedHomeSpecs() {
		if ms.ID == canonical || (ms.Alias != "" && ms.Alias == trimmed) {
			return ms.ID
		}
	}
	if sysID, err := agentic.NormalizeSystemID(agentic.CanonicalSystemID(canonical)); err == nil {
		for _, hid := range harnessregistry.IDs() {
			if hSys, herr := harnessregistry.ResolveSystemID(hid); herr == nil && hSys == sysID {
				return string(hid)
			}
		}
		for _, ms := range harnessregistry.ManagedHomeSpecs() {
			if msSys, merr := agentic.NormalizeSystemID(agentic.CanonicalSystemID(ms.ID)); merr == nil && msSys == sysID {
				return ms.ID
			}
		}
	}
	return canonical
}

func normalizePluginsLayer(cfg *PluginsConfig) error {
	if cfg == nil {
		return nil
	}
	if len(cfg.Vendors) > 0 {
		for id, v := range cfg.Vendors {
			if len(v.AllowedHarnesses) == 0 {
				continue
			}
			norm := make([]string, 0, len(v.AllowedHarnesses))
			seen := make(map[string]struct{}, len(v.AllowedHarnesses))
			for _, h := range v.AllowedHarnesses {
				ch := CanonicalHarnessKey(h)
				if _, dup := seen[ch]; dup {
					return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("vendor plugin %q duplicate allowed_harnesses entry %q", id, ch), "")
				}
				seen[ch] = struct{}{}
				norm = append(norm, ch)
			}
			v.AllowedHarnesses = norm
			cfg.Vendors[id] = v
		}
	}
	if len(cfg.Bindings) > 0 {
		normBindings := make(map[string]PluginBindingEntry, len(cfg.Bindings))
		for hID, b := range cfg.Bindings {
			ch := CanonicalHarnessKey(hID)
			if _, dup := normBindings[ch]; dup {
				return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("duplicate aliased plugin binding key for harness %q", ch), "")
			}
			normBindings[ch] = b
		}
		cfg.Bindings = normBindings
	}
	return nil
}

func isPluginPathLocked(locks []string, section, id string) bool {
	for _, l := range locks {
		if l == "plugins" || l == "plugins."+section || (id != "" && l == "plugins."+section+"."+id) {
			return true
		}
	}
	return false
}

// mergePluginsConfig performs atomic whole-entry replacement for vendors,
// harnesses, and bindings, honoring 1-, 2-, and 3-segment system locks.
func mergePluginsConfig(sys, user PluginsConfig, sysLocks []string) PluginsConfig {
	out := PluginsConfig{
		Vendors:   map[string]VendorPluginEntry{},
		Harnesses: map[string]HarnessPluginEntry{},
		Bindings:  map[string]PluginBindingEntry{},
	}
	for id, v := range sys.Vendors {
		out.Vendors[id] = cloneVendorEntry(v)
	}
	for id, v := range user.Vendors {
		if isPluginPathLocked(sysLocks, "vendors", id) {
			continue
		}
		out.Vendors[id] = cloneVendorEntry(v)
	}
	for id, h := range sys.Harnesses {
		out.Harnesses[id] = cloneHarnessEntry(h)
	}
	for id, h := range user.Harnesses {
		if isPluginPathLocked(sysLocks, "harnesses", id) {
			continue
		}
		out.Harnesses[id] = cloneHarnessEntry(h)
	}
	for id, b := range sys.Bindings {
		out.Bindings[id] = cloneBindingEntry(b)
	}
	for id, b := range user.Bindings {
		if isPluginPathLocked(sysLocks, "bindings", id) {
			continue
		}
		out.Bindings[id] = cloneBindingEntry(b)
	}
	return out
}

func cloneVendorEntry(e VendorPluginEntry) VendorPluginEntry {
	out := e
	out.AllowedHarnesses = slices.Clone(e.AllowedHarnesses)
	out.AllowedAuthEnv = slices.Clone(e.AllowedAuthEnv)
	if e.Config != nil {
		out.Config = maps.Clone(e.Config)
	}
	return out
}

func cloneHarnessEntry(e HarnessPluginEntry) HarnessPluginEntry {
	out := e
	out.AllowedVendors = slices.Clone(e.AllowedVendors)
	out.AllowedCredentialTargets = slices.Clone(e.AllowedCredentialTargets)
	if e.Config != nil {
		out.Config = maps.Clone(e.Config)
	}
	return out
}

func cloneBindingEntry(e PluginBindingEntry) PluginBindingEntry {
	out := e
	if e.ModelVendors != nil {
		out.ModelVendors = maps.Clone(e.ModelVendors)
	}
	return out
}

// IsBuiltInHarness dynamically checks authoritative built-in harness registries
// (harnessregistry static entries, managed-home specs, and agentic.Default)
// with zero duplicated ID tables.
func IsBuiltInHarness(id string) bool {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return false
	}
	canonical := harnessregistry.CanonicalID(harnessapi.ID(trimmed))
	if _, err := harnessregistry.Lookup(canonical); err == nil {
		return true
	}
	for _, ms := range harnessregistry.ManagedHomeSpecs() {
		if ms.ID == trimmed || ms.ID == string(canonical) || (ms.Alias != "" && ms.Alias == trimmed) {
			return true
		}
	}
	if sysID, err := agentic.NormalizeSystemID(agentic.CanonicalSystemID(trimmed)); err == nil {
		if _, ok := agentic.Default.Lookup(sysID); ok {
			return true
		}
	}
	return false
}

// IsBuiltInVendor dynamically checks authoritative built-in vendor registries
// and built-in model prefix namespaces (such as "kimi-code/") with zero
// duplicated ID tables.
func IsBuiltInVendor(id string) bool {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return false
	}
	if vid, err := vendorplugin.NormalizeVendorID(trimmed); err == nil {
		if _, ok := vendorplugin.Default.Lookup(vid); ok {
			return true
		}
	}
	return false
}

func collidesWithBuiltInRegistry(id string) bool {
	if IsBuiltInHarness(id) || IsBuiltInVendor(id) {
		return true
	}
	// Also reserve any prefix before "/" used by built-in model IDs (e.g. kimi-code/k3-256k).
	for _, vid := range vendorplugin.Default.VendorIDs() {
		if v, ok := vendorplugin.Default.Lookup(vid); ok {
			for _, m := range v.Models() {
				if pfx, _, hasSlash := strings.Cut(string(m.ID), "/"); hasSlash && pfx == id {
					return true
				}
			}
		}
	}
	for _, decl := range vendorplugin.Default.RuntimeDeclarations() {
		if string(decl.ID) == id {
			return true
		}
		for _, m := range decl.Models {
			if pfx, _, hasSlash := strings.Cut(string(m.ID), "/"); hasSlash && pfx == id {
				return true
			}
		}
	}
	return false
}

func validatePluginsLayerShape(cfg *PluginsConfig) error {
	if len(cfg.Vendors) > maxVendorPlugins || len(cfg.Harnesses) > maxHarnessPlugins || len(cfg.Bindings) > maxPluginBindings {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, "plugins registry exceeds max entries (32)", "")
	}
	for id, v := range cfg.Vendors {
		if err := pluginsdk.ValidatePluginID(id); err != nil || collidesWithBuiltInRegistry(id) {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid or colliding vendor plugin id %q", id), "")
		}
		if _, err := pluginsdk.EncodeBoundedJSON(v, maxPluginEntryLen); err != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("vendor plugin %q exceeds 16 KiB", id), "")
		}
		if err := pluginsdk.ValidateAbsCleanPath(v.Binary); err != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("vendor plugin %q binary: %v", id, err), "")
		}
		if err := pluginsdk.ValidateSHA256Pin(v.SHA256); err != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginHashMismatch, fmt.Sprintf("vendor plugin %q sha256: %v", id, err), "")
		}
		if t := v.EffectiveTimeoutSeconds(); t < 1 || t > 60 {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("vendor plugin %q timeout_seconds out of bounds (1..60)", id), "")
		}
		if len(v.AllowedHarnesses) > 16 || len(v.AllowedAuthEnv) > 16 {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("vendor plugin %q allowlist exceeds 16", id), "")
		}
		for _, k := range v.AllowedAuthEnv {
			if pluginsdk.IsForbiddenAuthGrantEnv(k) {
				return pluginsdk.NewPluginError(pluginsdk.ErrUnauthorizedAuthEnv, fmt.Sprintf("vendor plugin %q forbidden allowed_auth_env %q", id, k), "")
			}
		}
		if err := pluginsdk.ValidateNonSecretConfig(v.Config); err != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("vendor plugin %q config: %v", id, err), "")
		}
	}
	for id, h := range cfg.Harnesses {
		if err := pluginsdk.ValidatePluginID(id); err != nil || collidesWithBuiltInRegistry(id) {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("invalid or colliding harness plugin id %q", id), "")
		}
		if _, err := pluginsdk.EncodeBoundedJSON(h, maxPluginEntryLen); err != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("harness plugin %q exceeds 16 KiB", id), "")
		}
		if err := pluginsdk.ValidateAbsCleanPath(h.Binary); err != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("harness plugin %q binary: %v", id, err), "")
		}
		if err := pluginsdk.ValidateSHA256Pin(h.SHA256); err != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginHashMismatch, fmt.Sprintf("harness plugin %q sha256: %v", id, err), "")
		}
		if t := h.EffectiveTimeoutSeconds(); t < 1 || t > 60 {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("harness plugin %q timeout_seconds out of bounds (1..60)", id), "")
		}
		if len(h.AllowedVendors) > 16 || len(h.AllowedCredentialTargets) > 16 {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("harness plugin %q allowlist exceeds 16", id), "")
		}
		for _, k := range h.AllowedCredentialTargets {
			if pluginsdk.IsForbiddenAuthGrantEnv(k) {
				return pluginsdk.NewPluginError(pluginsdk.ErrUnauthorizedAuthEnv, fmt.Sprintf("harness plugin %q forbidden allowed_credential_targets %q", id, k), "")
			}
		}
		if err := pluginsdk.ValidateNonSecretConfig(h.Config); err != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("harness plugin %q config: %v", id, err), "")
		}
	}
	for hID, b := range cfg.Bindings {
		if !IsBuiltInHarness(hID) && pluginsdk.ValidatePluginID(hID) != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrUnknownHarness, fmt.Sprintf("binding harness %q invalid", hID), "")
		}
		if len(b.ModelVendors) > 64 {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("binding %q model_vendors exceeds 64", hID), "")
		}
		for m := range b.ModelVendors {
			if err := pluginsdk.ValidateModelID(m); err != nil {
				return pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, err.Error(), "")
			}
		}
	}
	return nil
}

// ValidateEffectivePlugins enforces cross-reference validity after layer merge.
func ValidateEffectivePlugins(cfg *PluginsConfig) error {
	if err := normalizePluginsLayer(cfg); err != nil {
		return err
	}
	if err := validatePluginsLayerShape(cfg); err != nil {
		return err
	}
	for hID, b := range cfg.Bindings {
		if !IsBuiltInHarness(hID) {
			if _, ok := cfg.Harnesses[hID]; !ok {
				return pluginsdk.NewPluginError(pluginsdk.ErrUnknownHarness, fmt.Sprintf("binding references unregistered harness %q", hID), "")
			}
		}
		if b.DefaultVendor != "" && !IsBuiltInVendor(b.DefaultVendor) {
			if _, ok := cfg.Vendors[b.DefaultVendor]; !ok {
				return pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("binding %q default_vendor %q not registered", hID, b.DefaultVendor), "")
			}
		}
		for m, vID := range b.ModelVendors {
			if !IsBuiltInVendor(vID) {
				if _, ok := cfg.Vendors[vID]; !ok {
					return pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("binding %q model %q vendor %q not registered", hID, m, vID), "")
				}
			}
		}
	}
	return nil
}

// CanonicalPluginsSHA256 computes a deterministic SHA-256 digest over the
// normalized effective PluginsConfig matching Rust's canonical_plugins_sha256
// byte-for-byte.
func CanonicalPluginsSHA256(cfg *PluginsConfig) (string, error) {
	if cfg == nil || (len(cfg.Vendors) == 0 && len(cfg.Harnesses) == 0 && len(cfg.Bindings) == 0) {
		sum := sha256.Sum256([]byte("{}"))
		return hex.EncodeToString(sum[:]), nil
	}
	norm := map[string]any{}
	if len(cfg.Bindings) > 0 {
		bm := map[string]any{}
		for hID, b := range cfg.Bindings {
			ch := CanonicalHarnessKey(hID)
			if _, dup := bm[ch]; dup {
				return "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("duplicate aliased plugin binding key %q", ch), "")
			}
			entry := map[string]any{}
			if b.DefaultVendor != "" {
				entry["default_vendor"] = b.DefaultVendor
			}
			if len(b.ModelVendors) > 0 {
				entry["model_vendors"] = b.ModelVendors
			}
			bm[ch] = entry
		}
		norm["bindings"] = bm
	}
	if len(cfg.Harnesses) > 0 {
		hm := map[string]any{}
		for id, h := range cfg.Harnesses {
			entry := map[string]any{
				"binary":          h.Binary,
				"enabled":         h.IsEnabled(),
				"sha256":          h.SHA256,
				"timeout_seconds": h.EffectiveTimeoutSeconds(),
			}
			if len(h.AllowedCredentialTargets) > 0 {
				s := slices.Clone(h.AllowedCredentialTargets)
				slices.Sort(s)
				entry["allowed_credential_targets"] = s
			}
			if len(h.AllowedVendors) > 0 {
				s := slices.Clone(h.AllowedVendors)
				slices.Sort(s)
				entry["allowed_vendors"] = s
			}
			if len(h.Config) > 0 {
				entry["config"] = h.Config
			}
			hm[id] = entry
		}
		norm["harnesses"] = hm
	}
	if len(cfg.Vendors) > 0 {
		vm := map[string]any{}
		for id, v := range cfg.Vendors {
			entry := map[string]any{
				"allow_usage_env": v.EffectiveAllowUsageEnv(),
				"binary":          v.Binary,
				"enabled":         v.IsEnabled(),
				"sha256":          v.SHA256,
				"timeout_seconds": v.EffectiveTimeoutSeconds(),
			}
			if len(v.AllowedAuthEnv) > 0 {
				s := slices.Clone(v.AllowedAuthEnv)
				slices.Sort(s)
				entry["allowed_auth_env"] = s
			}
			if len(v.AllowedHarnesses) > 0 {
				s := make([]string, len(v.AllowedHarnesses))
				for i, h := range v.AllowedHarnesses {
					s[i] = CanonicalHarnessKey(h)
				}
				slices.Sort(s)
				entry["allowed_harnesses"] = s
			}
			if len(v.Config) > 0 {
				entry["config"] = v.Config
			}
			vm[id] = entry
		}
		norm["vendors"] = vm
	}
	raw, err := pluginsdk.EncodeBoundedJSON(norm, maxConfigFileBytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
