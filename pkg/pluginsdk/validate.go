package pluginsdk

import (
	"bytes"
	"fmt"
	"math"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	pluginIDRe         = regexp.MustCompile(`^[a-z](?:[a-z0-9]|-[a-z0-9]){1,63}$`)
	harnessIDRe        = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
	vendorIDRe         = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
	envKeyRe           = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	providerIDRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	headerNameRe       = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]+$`)
	capTokenRe         = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	sha256HexRe        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	strictRFC3339Re    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$`)
	strictUTCRFC3339Re = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)
)

// SanitizeDiagnostic removes ASCII control characters and Unicode bidi/zero-width
// formatting characters and bounds output length in UTF-8 bytes.
func SanitizeDiagnostic(s string, maxBytes int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x200b && r <= 0x200f) || (r >= 0x2028 && r <= 0x202f) || (r >= 0x2060 && r <= 0x206f) || r == 0xfeff {
			b.WriteByte(' ')
			continue
		}
		if maxBytes > 0 && b.Len()+len(string(r)) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// ValidatePluginID checks structural PluginId syntax (2..=64 ASCII bytes,
// lowercase letter-first, single non-consecutive hyphens, no underscores) and
// protocol-generic reserved keywords. Callers in Curator Runtime additionally
// enforce dynamic collision rejection against registered built-in harnesses and
// vendors.
func ValidatePluginID(id string) error {
	if len(id) < 2 || len(id) > 64 || !pluginIDRe.MatchString(id) {
		return fmt.Errorf("invalid plugin_id %q: must be 2..64 lowercase ASCII chars matching ^[a-z](?:[a-z0-9]|-[a-z0-9]){1,63}$", id)
	}
	switch id {
	case "default", "none", "all", "builtin", "built-in", "system", "plugin", "plugins", "kimi-code", "local-models":
		return fmt.Errorf("reserved plugin_id %q", id)
	}
	return nil
}

// ValidateSHA256Pin verifies an exact 64-character lowercase hex SHA-256 digest.
func ValidateSHA256Pin(pin string) error {
	if len(pin) != 64 || !sha256HexRe.MatchString(pin) {
		return fmt.Errorf("invalid sha256 pin: expected 64 lowercase hex characters")
	}
	return nil
}

// ValidateAbsCleanPath verifies an absolute clean path (2..=512 Unicode chars, no "..",
// no trailing slash, no control chars or NUL).
func ValidateAbsCleanPath(p string) error {
	rLen := utf8.RuneCountInString(p)
	if rLen < 2 || rLen > 512 || !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return fmt.Errorf("path %q must be a clean absolute path (2..512 chars)", p)
	}
	if strings.IndexFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("path %q contains control characters", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("path %q contains relative traversal segment", p)
		}
	}
	if path.Clean(p) != p {
		return fmt.Errorf("path %q is not canonically normalized", p)
	}
	return nil
}

// ValidateEnvKey checks POSIX uppercase environment key grammar.
func ValidateEnvKey(k string) error {
	if len(k) == 0 || len(k) > 64 || !envKeyRe.MatchString(k) {
		return fmt.Errorf("invalid env key %q", k)
	}
	return nil
}

// ValidateModelID checks model ID bounds (1..=128 Unicode chars, no whitespace/control).
func ValidateModelID(id string) error {
	rLen := utf8.RuneCountInString(id)
	if rLen == 0 || rLen > 128 {
		return fmt.Errorf("invalid model id length %d", rLen)
	}
	if strings.IndexFunc(id, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("invalid model id %q", id)
	}
	return nil
}

// ValidateWireProtocol checks the closed wire_protocol vocabulary.
func ValidateWireProtocol(w string) error {
	switch w {
	case WireOpenAIResponses, WireOpenAIChat, WireAnthropicMessages, WireGoogleGenAI, WireCustom:
		return nil
	default:
		return fmt.Errorf("unsupported wire_protocol %q", w)
	}
}

// ValidateEffortToken checks the closed effort vocabulary.
func ValidateEffortToken(e string) error {
	switch e {
	case "minimal", "low", "medium", "high", "xhigh", "max":
		return nil
	default:
		return fmt.Errorf("invalid effort token %q", e)
	}
}

// IsForbiddenAuthGrantEnv reports whether key may NEVER be granted in
// allowed_auth_env or allowed_credential_targets (loader, shell, proxy,
// managed-home, and Curator control variables).
func IsForbiddenAuthGrantEnv(key string) bool {
	if ValidateEnvKey(key) != nil {
		return true
	}
	u := strings.ToUpper(key)
	for _, p := range []string{
		"LD_", "DYLD_", "PYTHON", "NODE_", "PERL5", "BASH_FUNC_",
		"HALIGWARD_", "ARCHON_", "CURATOR_", "GIT_", "PIP_", "UV_", "NPM_CONFIG",
	} {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	if strings.HasSuffix(u, "_PROXY") {
		return true
	}
	switch u {
	case "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "USER", "LOGNAME", "SHELL",
		"IFS", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "ZDOTDIR",
		"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
		"RES_OPTIONS", "HOSTALIASES", "LOCALDOMAIN", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
		"PATHEXT", "COMSPEC", "WINDIR", "SYSTEMROOT", "__PYVENV_LAUNCHER__",
		"RUBYOPT", "RUBYLIB", "PERLLIB", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
		"GCONV_PATH", "SSH_AUTH_SOCK", "SSL_CERT_FILE", "SSL_CERT_DIR",
		"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "CSK_PROJECT_ROOT",
		"CLAUDE_CONFIG_DIR", "CODEX_HOME", "KIMI_CODE_HOME", "ANTIGRAVITY_HOME",
		"ANTIGRAVITY_APP_DATA_DIR", "PI_CODING_AGENT_DIR",
		"AGY_ADC_AUTH", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "AGY_CLI_DISABLE_AUTO_UPDATE",
		"CLAUDECODE":
		return true
	}
	return false
}

// IsForbiddenOverlayEnv reports whether key may NEVER appear in non-secret
// plugin env overlays (includes all ForbiddenAuthGrantEnv PLUS raw credential vars).
func IsForbiddenOverlayEnv(key string) bool {
	if IsForbiddenAuthGrantEnv(key) {
		return true
	}
	u := strings.ToUpper(key)
	if strings.HasPrefix(u, "AWS_") {
		return true
	}
	switch u {
	case "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY",
		"GITHUB_TOKEN", "GH_TOKEN", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS",
		"GOOGLE_CLOUD_QUOTA_PROJECT", "GEMINI_API_KEY", "KIMI_API_KEY",
		"MOONSHOT_API_KEY", "DASHSCOPE_API_KEY":
		return true
	}
	return false
}

// IsProtectedUnsetEnv reports whether key may NEVER be placed in plugin env_unset.
func IsProtectedUnsetEnv(key string) bool {
	if ValidateEnvKey(key) != nil {
		return true
	}
	u := strings.ToUpper(key)
	for _, p := range []string{"CURATOR_", "HALIGWARD_", "ARCHON_"} {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	switch u {
	case "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TEMP", "TMP",
		"CLAUDE_CONFIG_DIR", "CODEX_HOME", "KIMI_CODE_HOME",
		"ANTIGRAVITY_HOME", "ANTIGRAVITY_APP_DATA_DIR", "PI_CODING_AGENT_DIR",
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "AGY_CLI_DISABLE_AUTO_UPDATE":
		return true
	}
	return false
}

// IsAdmittedBuiltInHarnessCredentialTarget reports whether target is admitted
// for the specific owning built-in harness in Quadrant 2 (matching Rust's
// independent launcher revalidation).
func IsAdmittedBuiltInHarnessCredentialTarget(harness, target string) bool {
	if IsForbiddenAuthGrantEnv(target) {
		return false
	}
	switch harness {
	case "codex_cli":
		return target == "OPENAI_API_KEY"
	case "claude_code":
		return target == "ANTHROPIC_API_KEY" || target == "ANTHROPIC_AUTH_TOKEN"
	default:
		return false
	}
}

// IsAdmittedCredentialTarget reports whether target is in the standard built-in
// credential target allowlist or explicitly permitted by harnessTargets.
func IsAdmittedCredentialTarget(target string, harnessTargets []string) bool {
	if IsForbiddenAuthGrantEnv(target) {
		return false
	}
	switch target {
	case "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
		"GOOGLE_API_KEY", "GEMINI_API_KEY", "KIMI_API_KEY",
		"MOONSHOT_API_KEY", "DASHSCOPE_API_KEY":
		return true
	}
	return slices.Contains(harnessTargets, target)
}

// ValidateNonSecretConfig bounds plugin config objects (<= 8 KiB, depth <= 8)
// and rejects suspicious secret-bearing property names as a defensive guardrail.
func ValidateNonSecretConfig(cfg map[string]any) error {
	if len(cfg) == 0 {
		return nil
	}
	if len(cfg) > 64 {
		return fmt.Errorf("config exceeds 64 top-level properties")
	}
	raw, err := EncodeBoundedJSON(cfg, MaxConfigBytes)
	if err != nil {
		return fmt.Errorf("config exceeds %d bytes", MaxConfigBytes)
	}
	_ = raw
	return walkNonSecretConfig(cfg, 0)
}

func walkNonSecretConfig(v any, depth int) error {
	if depth > 8 {
		return fmt.Errorf("config nesting depth exceeds 8")
	}
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			low := strings.ToLower(k)
			for _, bad := range []string{"secret", "token", "password", "passwd", "api_key", "apikey", "private_key", "bearer", "credential"} {
				if strings.Contains(low, bad) {
					return fmt.Errorf("config key %q appears to carry secret material; use allowed_auth_env instead", k)
				}
			}
			if err := walkNonSecretConfig(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range x {
			if err := walkNonSecretConfig(elem, depth+1); err != nil {
				return err
			}
		}
	case string:
		if strings.IndexFunc(x, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return fmt.Errorf("config string contains control characters")
		}
	}
	return nil
}

// ValidateEndpoint validates EndpointSpec (https:// or loopback http://127.0.0.1|::1).
func ValidateEndpoint(ep *EndpointSpec) error {
	if ep == nil {
		return nil
	}
	if !providerIDRe.MatchString(ep.ProviderID) || ep.ProviderID == "curator-gateway" || strings.HasPrefix(ep.ProviderID, "local-") {
		return fmt.Errorf("invalid endpoint provider_id %q", ep.ProviderID)
	}
	urlRunes := utf8.RuneCountInString(ep.BaseURL)
	if urlRunes < 10 || urlRunes > 512 || strings.TrimSpace(ep.BaseURL) != ep.BaseURL {
		return fmt.Errorf("invalid endpoint base_url length")
	}
	if strings.ContainsAny(ep.BaseURL, "\x00\r\n\t ") {
		return fmt.Errorf("endpoint base_url contains whitespace or control characters")
	}
	u, err := url.Parse(ep.BaseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("malformed endpoint base_url")
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid endpoint port %q", p)
		}
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(strings.Trim(u.Hostname(), "[]"))
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("http endpoint base_url must use literal loopback IP (127.0.0.1 or ::1)")
		}
	default:
		return fmt.Errorf("unsupported endpoint scheme %q", u.Scheme)
	}
	if len(ep.Headers) > 16 {
		return fmt.Errorf("endpoint headers exceed limit (16)")
	}
	for k, v := range ep.Headers {
		if len(k) == 0 || len(k) > 64 || !headerNameRe.MatchString(k) {
			return fmt.Errorf("invalid header name %q", k)
		}
		switch strings.ToLower(k) {
		case "authorization", "proxy-authorization", "cookie", "host", "content-length", "transfer-encoding", "connection", "x-api-key":
			return fmt.Errorf("forbidden endpoint header %q", k)
		}
		vRunes := utf8.RuneCountInString(v)
		if vRunes == 0 || vRunes > 1024 || strings.IndexFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return fmt.Errorf("invalid header value for %q", k)
		}
	}
	return nil
}

// ValidateStructuredAdapter validates an acp/v1 descriptor.
func ValidateStructuredAdapter(sa *StructuredAdapter) error {
	if sa == nil {
		return nil
	}
	if sa.Protocol != ACPProtocolV1 {
		return fmt.Errorf("unsupported structured_adapter protocol %q", sa.Protocol)
	}
	if len(sa.Argv) == 0 || len(sa.Argv) > 32 {
		return fmt.Errorf("structured_adapter argv must have 1..32 entries")
	}
	for _, a := range sa.Argv {
		if utf8.RuneCountInString(a) == 0 || utf8.RuneCountInString(a) > 512 || strings.IndexFunc(a, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return fmt.Errorf("invalid structured_adapter argv element")
		}
	}
	if len(sa.Capabilities) > 16 {
		return fmt.Errorf("structured_adapter capabilities exceed 16")
	}
	seen := map[string]struct{}{}
	for _, c := range sa.Capabilities {
		if !capTokenRe.MatchString(c) {
			return fmt.Errorf("invalid structured_adapter capability %q", c)
		}
		if _, dup := seen[c]; dup {
			return fmt.Errorf("duplicate structured_adapter capability %q", c)
		}
		seen[c] = struct{}{}
	}
	return nil
}

// ValidateVendorManifest enforces all SPEC-004 manifest invariants including
// unique model IDs, effort vocabulary rules, and wire protocol consistency.
func ValidateVendorManifest(m *VendorManifestResult, expectedID string) error {
	if m == nil {
		return NewPluginError(ErrPluginInvalidResponse, "nil vendor manifest", "")
	}
	if err := ValidatePluginID(m.ID); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
	}
	if expectedID != "" && m.ID != expectedID {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("manifest id %q != registered id %q", m.ID, expectedID), "")
	}
	if utf8.RuneCountInString(m.DisplayName) == 0 || utf8.RuneCountInString(m.DisplayName) > 128 || utf8.RuneCountInString(m.Version) == 0 || utf8.RuneCountInString(m.Version) > 64 {
		return NewPluginError(ErrPluginInvalidResponse, "manifest display_name or version out of bounds", "")
	}
	if len(m.WireProtocols) == 0 || len(m.WireProtocols) > 5 {
		return NewPluginError(ErrPluginInvalidResponse, "manifest wire_protocols must have 1..5 entries", "")
	}
	wpSet := map[string]struct{}{}
	for _, wp := range m.WireProtocols {
		if err := ValidateWireProtocol(wp); err != nil {
			return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
		}
		if _, dup := wpSet[wp]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate wire_protocol %q", wp), "")
		}
		wpSet[wp] = struct{}{}
	}
	if len(m.CompatibleHarnesses) == 0 || len(m.CompatibleHarnesses) > 16 {
		return NewPluginError(ErrPluginInvalidResponse, "manifest compatible_harnesses must have 1..16 entries", "")
	}
	chSet := map[string]struct{}{}
	for _, h := range m.CompatibleHarnesses {
		if !harnessIDRe.MatchString(h) {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid harness id %q", h), "")
		}
		if _, dup := chSet[h]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate compatible_harness %q", h), "")
		}
		chSet[h] = struct{}{}
	}
	if len(m.AuthEnvVars) > 16 {
		return NewPluginError(ErrPluginInvalidResponse, "manifest auth_env_vars exceeds 16", "")
	}
	authSet := map[string]struct{}{}
	for _, k := range m.AuthEnvVars {
		if IsForbiddenAuthGrantEnv(k) {
			return NewPluginError(ErrUnauthorizedAuthEnv, fmt.Sprintf("forbidden auth_env_var %q", k), "")
		}
		if _, dup := authSet[k]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate auth_env_var %q", k), "")
		}
		authSet[k] = struct{}{}
	}
	if len(m.Models) == 0 || len(m.Models) > 128 {
		return NewPluginError(ErrPluginInvalidResponse, "manifest models must have 1..128 entries", "")
	}
	modelIDs := map[string]struct{}{}
	for _, model := range m.Models {
		if err := ValidateModelID(model.ID); err != nil {
			return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
		}
		if _, dup := modelIDs[model.ID]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate model id %q", model.ID), "")
		}
		modelIDs[model.ID] = struct{}{}
		if utf8.RuneCountInString(model.DisplayName) > 128 {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("model %q display_name exceeds 128 chars", model.ID), "")
		}
		if model.AliasOf != "" {
			if err := ValidateModelID(model.AliasOf); err != nil {
				return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
			}
		}
		if _, ok := wpSet[model.WireProtocol]; !ok {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("model %q wire_protocol %q not in manifest wire_protocols", model.ID, model.WireProtocol), "")
		}
		if model.ContextWindow != 0 && (model.ContextWindow < 1024 || model.ContextWindow > 10000000) {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("model %q context_window out of bounds", model.ID), "")
		}
		switch model.EffortSupport {
		case EffortSupportNone:
			if len(model.EffortVocabulary) > 0 {
				return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("model %q effort_support=none must have empty effort_vocabulary", model.ID), "")
			}
		case EffortSupportOptional, EffortSupportRequired:
			if len(model.EffortVocabulary) == 0 || len(model.EffortVocabulary) > 6 {
				return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("model %q requires 1..6 effort_vocabulary tokens", model.ID), "")
			}
			seenEff := map[string]struct{}{}
			for _, e := range model.EffortVocabulary {
				if err := ValidateEffortToken(e); err != nil {
					return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
				}
				if _, dup := seenEff[e]; dup {
					return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate effort token %q", e), "")
				}
				seenEff[e] = struct{}{}
			}
		default:
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid effort_support %q", model.EffortSupport), "")
		}
		seenModelH := map[string]struct{}{}
		for _, h := range model.CompatibleHarnesses {
			if _, ok := chSet[h]; !ok {
				return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("model %q compatible_harness %q not in manifest compatible_harnesses", model.ID, h), "")
			}
			if _, dup := seenModelH[h]; dup {
				return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("model %q duplicate compatible_harness %q", model.ID, h), "")
			}
			seenModelH[h] = struct{}{}
		}
		seenTiers := map[string]struct{}{}
		for _, tier := range model.Tiers {
			switch tier {
			case "lead", "flagship", "heavy", "mid", "fast":
			default:
				return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid tier %q", tier), "")
			}
			if _, dup := seenTiers[tier]; dup {
				return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate tier %q", tier), "")
			}
			seenTiers[tier] = struct{}{}
		}
	}
	if m.DefaultModel != "" {
		if _, ok := modelIDs[m.DefaultModel]; !ok {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("default_model %q not declared in models", m.DefaultModel), "")
		}
	}
	return nil
}

// HasUnsafeControlOrFormat reports whether s contains any Unicode control
// character (C0 0x00..0x1F, DEL 0x7F, C1 0x80..0x9F including CSI U+009B),
// Unicode format character (Cf, including bidi overrides and zero-width marks),
// or Unicode line/paragraph separator (U+2028, U+2029).
func HasUnsafeControlOrFormat(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// ValidateVendorUsage validates a curator-vendor-plugin/v1 "usage" op response
// against schema bounds and semantic invariants (SPEC-004 & SPEC-006).
func ValidateVendorUsage(u *VendorUsageResult) error {
	if u == nil {
		return NewPluginError(ErrPluginInvalidResponse, "nil vendor usage result", "")
	}
	if utf8.RuneCountInString(u.Summary) > 256 || HasUnsafeControlOrFormat(u.Summary) {
		return NewPluginError(ErrPluginInvalidResponse, "vendor usage summary exceeds 256 runes or contains unsafe control/format characters", "")
	}
	if u.RemainingFraction != nil {
		v := *u.RemainingFraction
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
			return NewPluginError(ErrPluginInvalidResponse, "vendor usage remaining_fraction out of [0, 1] bounds", "")
		}
	}
	if u.ResetAt != "" {
		if utf8.RuneCountInString(u.ResetAt) > 64 || HasUnsafeControlOrFormat(u.ResetAt) {
			return NewPluginError(ErrPluginInvalidResponse, "vendor usage reset_at exceeds 64 runes or contains unsafe characters", "")
		}
		if !strictRFC3339Re.MatchString(u.ResetAt) {
			return NewPluginError(ErrPluginInvalidResponse, "vendor usage reset_at must match strict RFC 3339 format", "")
		}
		parsed, err := time.Parse(time.RFC3339Nano, u.ResetAt)
		if err != nil {
			return NewPluginError(ErrPluginInvalidResponse, "vendor usage reset_at must be valid RFC 3339", "")
		}
		utc := parsed.UTC()
		if utc.Year() < 1 || utc.Year() > 9999 || !strictUTCRFC3339Re.MatchString(utc.Format(time.RFC3339Nano)) {
			return NewPluginError(ErrPluginInvalidResponse, "vendor usage reset_at must be representable as a 4-digit UTC RFC 3339 timestamp", "")
		}
	}
	if !u.Supported && (u.RemainingFraction != nil || u.ResetAt != "") {
		return NewPluginError(ErrPluginInvalidResponse, "vendor usage supported=false must not carry remaining_fraction or reset_at", "")
	}
	return nil
}

// ValidateVendorProbe checks VendorProbeResult invariants.
func ValidateVendorProbe(p *VendorProbeResult) error {
	if p == nil {
		return NewPluginError(ErrPluginInvalidResponse, "nil vendor probe result", "")
	}
	switch p.Status {
	case ProbeReady, ProbeDegraded, ProbeUnavailable:
	default:
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid probe status %q", p.Status), "")
	}
	if len(p.MissingAuthEnv) > 16 {
		return NewPluginError(ErrPluginInvalidResponse, "missing_auth_env exceeds 16", "")
	}
	seenMissing := map[string]struct{}{}
	for _, k := range p.MissingAuthEnv {
		if err := ValidateEnvKey(k); err != nil {
			return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
		}
		if _, dup := seenMissing[k]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate missing_auth_env %q", k), "")
		}
		seenMissing[k] = struct{}{}
	}
	if utf8.RuneCountInString(p.Detail) > 512 {
		return NewPluginError(ErrPluginInvalidResponse, "probe detail exceeds 512 bytes", "")
	}
	return nil
}

// ValidateVendorOverlay enforces all SPEC-004 overlay invariants: exact echoes,
// <= 32 KiB serialized cap, wire protocol match, built-in extra_args rejection,
// endpoint checks, disjoint env/env_unset/credential_env_refs, and operator
// credential authorization intersection.
func ValidateVendorOverlay(
	ov *ResolveOverlayResult,
	expectedVendorID, expectedHarness, expectedModel, expectedWireProtocol string,
	isBuiltInHarness bool,
	authorizedAuthEnv []string,
	allowedCredTargets []string,
) error {
	if ov == nil {
		return NewPluginError(ErrPluginInvalidResponse, "nil resolve_overlay result", "")
	}
	if _, err := EncodeBoundedJSON(ov, MaxOverlayBytes); err != nil {
		return NewPluginError(ErrPluginResponseTooLarge, "resolve_overlay result exceeds 32 KiB cap", "")
	}
	if ov.VendorID != expectedVendorID || ov.Harness != expectedHarness || ov.Model != expectedModel {
		return NewPluginError(ErrPluginInvalidResponse, "resolve_overlay echo mismatch (vendor_id/harness/model)", "")
	}
	if err := ValidateModelID(ov.ModelWireID); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
	}
	if err := ValidateWireProtocol(ov.WireProtocol); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
	}
	if expectedWireProtocol != "" && ov.WireProtocol != expectedWireProtocol {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("overlay wire_protocol %q != declared model wire_protocol %q", ov.WireProtocol, expectedWireProtocol), "")
	}
	if err := ValidateEndpoint(ov.Endpoint); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
	}
	if isBuiltInHarness && len(ov.ExtraArgs) > 0 {
		return NewPluginError(ErrPluginInvalidResponse, "external vendor overlay must not emit extra_args for built-in harness", "")
	}
	if len(ov.ExtraArgs) > 32 {
		return NewPluginError(ErrPluginInvalidResponse, "overlay extra_args exceeds 32", "")
	}
	for _, a := range ov.ExtraArgs {
		if utf8.RuneCountInString(a) == 0 || utf8.RuneCountInString(a) > 512 || strings.IndexFunc(a, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return NewPluginError(ErrPluginInvalidResponse, "invalid overlay extra_args element", "")
		}
	}
	if len(ov.Env) > 32 || len(ov.EnvUnset) > 32 || len(ov.CredentialEnvRefs) > 16 {
		return NewPluginError(ErrPluginInvalidResponse, "overlay env maps exceed bounds", "")
	}
	for k, v := range ov.Env {
		if IsForbiddenOverlayEnv(k) {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("forbidden overlay env key %q", k), "")
		}
		if utf8.RuneCountInString(v) > 4096 || strings.ContainsRune(v, '\x00') {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid overlay env value for %q", k), "")
		}
		if slices.Contains(ov.EnvUnset, k) {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("overlay key %q present in both env and env_unset", k), "")
		}
		if _, dup := ov.CredentialEnvRefs[k]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("overlay key %q present in both env and credential_env_refs", k), "")
		}
	}
	seenUnset := map[string]struct{}{}
	for _, k := range ov.EnvUnset {
		if IsProtectedUnsetEnv(k) {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("forbidden overlay env_unset key %q", k), "")
		}
		if _, dup := seenUnset[k]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate env_unset key %q", k), "")
		}
		seenUnset[k] = struct{}{}
	}
	for target, source := range ov.CredentialEnvRefs {
		if isBuiltInHarness {
			if !IsAdmittedBuiltInHarnessCredentialTarget(expectedHarness, target) {
				return NewPluginError(ErrUnauthorizedAuthEnv, fmt.Sprintf("unauthorized credential target %q for built-in harness %q", target, expectedHarness), "")
			}
		} else if !IsAdmittedCredentialTarget(target, allowedCredTargets) {
			return NewPluginError(ErrUnauthorizedAuthEnv, fmt.Sprintf("unauthorized credential target %q", target), "")
		}
		if !slices.Contains(authorizedAuthEnv, source) || IsForbiddenAuthGrantEnv(source) {
			return NewPluginError(ErrUnauthorizedAuthEnv, fmt.Sprintf("unauthorized credential source %q", source), "")
		}
		if _, dup := seenUnset[target]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("credential target %q also in env_unset", target), "")
		}
	}
	return nil
}

// ValidateHarnessManifest enforces SPEC-005 harness manifest invariants.
func ValidateHarnessManifest(m *HarnessManifestResult, expectedID string) error {
	if m == nil {
		return NewPluginError(ErrPluginInvalidResponse, "nil harness manifest", "")
	}
	if err := ValidatePluginID(m.ID); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
	}
	if expectedID != "" && m.ID != expectedID {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("manifest id %q != registered id %q", m.ID, expectedID), "")
	}
	if utf8.RuneCountInString(m.DisplayName) == 0 || utf8.RuneCountInString(m.DisplayName) > 128 || utf8.RuneCountInString(m.Version) == 0 || utf8.RuneCountInString(m.Version) > 64 {
		return NewPluginError(ErrPluginInvalidResponse, "manifest display_name or version out of bounds", "")
	}
	if len(m.SupportedWireProtocols) == 0 || len(m.SupportedWireProtocols) > 5 {
		return NewPluginError(ErrPluginInvalidResponse, "supported_wire_protocols must have 1..5 entries", "")
	}
	seenWP := map[string]struct{}{}
	for _, wp := range m.SupportedWireProtocols {
		if err := ValidateWireProtocol(wp); err != nil {
			return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
		}
		if _, dup := seenWP[wp]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate wire_protocol %q", wp), "")
		}
		seenWP[wp] = struct{}{}
	}
	if len(m.SupportedModes) != 1 || m.SupportedModes[0] != "interactive" {
		return NewPluginError(ErrPluginInvalidResponse, "supported_modes must be [\"interactive\"] in v1", "")
	}
	switch m.EffortTransport {
	case EffortTransportNone, EffortTransportFlag, EffortTransportEnv:
	default:
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid effort_transport %q", m.EffortTransport), "")
	}
	if len(m.Capabilities) > 16 {
		return NewPluginError(ErrPluginInvalidResponse, "capabilities exceeds 16", "")
	}
	seenCap := map[string]struct{}{}
	for _, c := range m.Capabilities {
		if !capTokenRe.MatchString(c) {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid capability %q", c), "")
		}
		if _, dup := seenCap[c]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate capability %q", c), "")
		}
		seenCap[c] = struct{}{}
	}
	if len(m.AllowedCredentialTargets) > 16 {
		return NewPluginError(ErrPluginInvalidResponse, "allowed_credential_targets exceeds 16", "")
	}
	seenTargets := map[string]struct{}{}
	for _, k := range m.AllowedCredentialTargets {
		if IsForbiddenAuthGrantEnv(k) {
			return NewPluginError(ErrUnauthorizedAuthEnv, fmt.Sprintf("forbidden credential target %q", k), "")
		}
		if _, dup := seenTargets[k]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate allowed_credential_targets %q", k), "")
		}
		seenTargets[k] = struct{}{}
	}
	if err := ValidateStructuredAdapter(m.StructuredAdapter); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
	}
	return nil
}

// ValidateHarnessProbe checks HarnessProbeResult invariants.
func ValidateHarnessProbe(p *HarnessProbeResult) error {
	if p == nil {
		return NewPluginError(ErrPluginInvalidResponse, "nil harness probe result", "")
	}
	switch p.Status {
	case ProbeReady, ProbeDegraded, ProbeUnavailable:
	default:
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid probe status %q", p.Status), "")
	}
	if p.Binary != "" {
		if err := ValidateAbsCleanPath(p.Binary); err != nil {
			return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
		}
	}
	if utf8.RuneCountInString(p.DetectedVersion) > 64 || utf8.RuneCountInString(p.Detail) > 512 {
		return NewPluginError(ErrPluginInvalidResponse, "probe version or detail exceeds bounds", "")
	}
	return nil
}

// ValidateResponseEnvelope enforces the closed mutually exclusive success/error
// envelope invariant required by both v1 JSON schemas (ok=true requires result
// and forbids error; ok=false requires error and forbids result).
func ValidateResponseEnvelope(resp *ResponseEnvelope) error {
	if resp == nil {
		return NewPluginError(ErrPluginInvalidResponse, "nil response envelope", "")
	}
	trimmedRes := bytes.TrimSpace(resp.Result)
	hasResult := len(trimmedRes) > 0
	if hasResult && bytes.Equal(trimmedRes, []byte("null")) {
		return NewPluginError(ErrPluginInvalidResponse, "response result must not be null", "")
	}
	hasError := resp.Error != nil
	if resp.OK {
		if !hasResult || hasError {
			return NewPluginError(ErrPluginInvalidResponse, "ok=true response must include result and omit error", "")
		}
	} else {
		if !hasError || hasResult {
			return NewPluginError(ErrPluginInvalidResponse, "ok=false response must include error and omit result", "")
		}
		msgRunes := utf8.RuneCountInString(resp.Error.Message)
		hintRunes := utf8.RuneCountInString(resp.Error.Hint)
		if len(resp.Error.Code) == 0 || msgRunes == 0 || msgRunes > 512 || hintRunes > 256 {
			return NewPluginError(ErrPluginInvalidResponse, "error envelope code/message/hint out of schema bounds", "")
		}
	}
	return nil
}

// ValidatePlanLaunchPayload enforces complete SPEC-005 plan_launch request
// schema bounds before dispatching plan_launch (shared by runtime & SDK).
func ValidatePlanLaunchPayload(req *PlanLaunchPayload) error {
	if req == nil {
		return NewPluginError(ErrPluginInvalidResponse, "nil plan_launch payload", "")
	}
	if err := ValidatePluginID(req.Harness); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid plan_launch harness: %v", err), "")
	}
	if req.Mode != "interactive" {
		return NewPluginError(ErrUnsupportedMode, fmt.Sprintf("unsupported plan_launch mode %q", req.Mode), "")
	}
	if err := ValidateModelID(req.Model); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid plan_launch model: %v", err), "")
	}
	if req.Effort != "" {
		switch req.Effort {
		case "minimal", "low", "medium", "high", "xhigh", "max":
		default:
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid plan_launch effort %q", req.Effort), "")
		}
	}
	if req.Permissions != "native" && req.Permissions != "yolo" {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid plan_launch permissions %q", req.Permissions), "")
	}
	if req.WorkDir != "" {
		if err := ValidateAbsCleanPath(req.WorkDir); err != nil {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid plan_launch work_dir: %v", err), "")
		}
	}
	switch req.Resume.Mode {
	case "none", "last":
		if req.Resume.SessionID != "" {
			return NewPluginError(ErrPluginInvalidResponse, "resume session_id must be omitted when mode is none or last", "")
		}
	case "id":
		sidRunes := utf8.RuneCountInString(req.Resume.SessionID)
		if sidRunes == 0 || sidRunes > 128 || strings.IndexFunc(req.Resume.SessionID, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
			return NewPluginError(ErrPluginInvalidResponse, "resume mode=id requires a valid non-empty session_id", "")
		}
	default:
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid resume mode %q", req.Resume.Mode), "")
	}
	if len(req.ExtraArgs) > 32 {
		return NewPluginError(ErrPluginRequestTooLarge, "plan_launch extra_args exceeds 32 entries", "")
	}
	for _, a := range req.ExtraArgs {
		if utf8.RuneCountInString(a) > 2048 || strings.ContainsRune(a, '\x00') {
			return NewPluginError(ErrPluginRequestTooLarge, "plan_launch extra_args element exceeds 2048 chars or contains NUL", "")
		}
	}
	if err := ValidateNonSecretConfig(req.Config); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid plan_launch config: %v", err), "")
	}
	vd := &req.VendorDescriptor
	switch vd.Origin {
	case "builtin":
		if len(vd.VendorID) < 2 || len(vd.VendorID) > 64 || !vendorIDRe.MatchString(vd.VendorID) {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid vendor_descriptor.vendor_id %q", vd.VendorID), "")
		}
	case "plugin":
		if err := ValidatePluginID(vd.VendorID); err != nil {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid vendor_descriptor.vendor_id: %v", err), "")
		}
	default:
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid vendor_descriptor.origin %q", vd.Origin), "")
	}
	if err := ValidateWireProtocol(vd.WireProtocol); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid vendor_descriptor.wire_protocol: %v", err), "")
	}
	if err := ValidateModelID(vd.ModelWireID); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid vendor_descriptor.model_wire_id: %v", err), "")
	}
	if err := ValidateEndpoint(vd.Endpoint); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid vendor_descriptor.endpoint: %v", err), "")
	}
	if len(vd.Env) > 32 {
		return NewPluginError(ErrPluginInvalidResponse, "vendor_descriptor.env exceeds 32 entries", "")
	}
	for k, v := range vd.Env {
		if err := ValidateEnvKey(k); err != nil || utf8.RuneCountInString(v) > 4096 || strings.ContainsRune(v, '\x00') {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid vendor_descriptor.env entry %q", k), "")
		}
	}
	if len(vd.EnvUnset) > 32 {
		return NewPluginError(ErrPluginInvalidResponse, "vendor_descriptor.env_unset exceeds 32 entries", "")
	}
	seenUnset := map[string]struct{}{}
	for _, k := range vd.EnvUnset {
		if err := ValidateEnvKey(k); err != nil {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid vendor_descriptor.env_unset %q", k), "")
		}
		if _, dup := seenUnset[k]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate vendor_descriptor.env_unset %q", k), "")
		}
		seenUnset[k] = struct{}{}
	}
	if len(vd.CredentialEnvNames) > 16 {
		return NewPluginError(ErrPluginInvalidResponse, "vendor_descriptor.credential_env_names exceeds 16 entries", "")
	}
	seenCred := map[string]struct{}{}
	for _, k := range vd.CredentialEnvNames {
		if err := ValidateEnvKey(k); err != nil {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid vendor_descriptor.credential_env_names %q", k), "")
		}
		if _, dup := seenCred[k]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate vendor_descriptor.credential_env_names %q", k), "")
		}
		seenCred[k] = struct{}{}
	}
	if len(vd.ExtraArgs) > 32 {
		return NewPluginError(ErrPluginInvalidResponse, "vendor_descriptor.extra_args exceeds 32 entries", "")
	}
	for _, a := range vd.ExtraArgs {
		if utf8.RuneCountInString(a) == 0 || utf8.RuneCountInString(a) > 512 || strings.IndexFunc(a, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return NewPluginError(ErrPluginInvalidResponse, "invalid vendor_descriptor.extra_args element", "")
		}
	}
	return nil
}

// ValidatePlanLaunchResult enforces all SPEC-005 plan_launch response invariants.
func ValidatePlanLaunchResult(
	res *PlanLaunchResult,
	expectedHarness, expectedModel, expectedPerm string,
	admittedCredentialNames []string,
) error {
	if res == nil {
		return NewPluginError(ErrPluginInvalidResponse, "nil plan_launch result", "")
	}
	if res.Harness != expectedHarness {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("plan_launch harness %q != %q", res.Harness, expectedHarness), "")
	}
	if expectedModel != "" && res.Model != expectedModel {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("plan_launch model %q != %q", res.Model, expectedModel), "")
	}
	if err := ValidateModelID(res.Model); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
	}
	if res.PermissionMode != "native" && res.PermissionMode != "yolo" {
		return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid permission_mode %q", res.PermissionMode), "")
	}
	if res.PermissionMode != expectedPerm {
		return NewPluginError(ErrPermissionEscalation, fmt.Sprintf("plan_launch permission_mode %q != requested %q", res.PermissionMode, expectedPerm), "")
	}
	if err := ValidateAbsCleanPath(res.Binary); err != nil {
		return NewPluginError(ErrLaunchBinaryUntrusted, err.Error(), "")
	}
	if len(res.Argv) > 128 {
		return NewPluginError(ErrPluginInvalidResponse, "plan_launch argv exceeds 128 elements", "")
	}
	for _, a := range res.Argv {
		if utf8.RuneCountInString(a) > 4096 || strings.ContainsRune(a, '\x00') {
			return NewPluginError(ErrPluginInvalidResponse, "invalid plan_launch argv element", "")
		}
	}
	if len(res.Env) > 32 || len(res.EnvUnset) > 32 || len(res.CredentialEnvNames) > 16 {
		return NewPluginError(ErrPluginInvalidResponse, "plan_launch env collections exceed bounds", "")
	}
	seenUnset := map[string]struct{}{}
	for _, k := range res.EnvUnset {
		if IsProtectedUnsetEnv(k) {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("forbidden plan_launch env_unset %q", k), "")
		}
		if _, dup := seenUnset[k]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate env_unset %q", k), "")
		}
		seenUnset[k] = struct{}{}
	}
	seenCred := map[string]struct{}{}
	for _, k := range res.CredentialEnvNames {
		if !slices.Contains(admittedCredentialNames, k) {
			return NewPluginError(ErrUnauthorizedAuthEnv, fmt.Sprintf("harness requested undeclared credential env %q", k), "")
		}
		if _, dup := seenCred[k]; dup {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("duplicate credential_env_name %q", k), "")
		}
		if _, conflict := seenUnset[k]; conflict {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("credential env %q also in env_unset", k), "")
		}
		seenCred[k] = struct{}{}
	}
	for k, v := range res.Env {
		if IsForbiddenOverlayEnv(k) {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("forbidden plan_launch env key %q", k), "")
		}
		if utf8.RuneCountInString(v) > 4096 || strings.ContainsRune(v, '\x00') {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("invalid plan_launch env value for %q", k), "")
		}
		if _, conflict := seenUnset[k]; conflict {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("env key %q present in both env and env_unset", k), "")
		}
		if _, conflict := seenCred[k]; conflict {
			return NewPluginError(ErrPluginInvalidResponse, fmt.Sprintf("env key %q present in both env and credential_env_names", k), "")
		}
	}
	if err := ValidateStructuredAdapter(res.StructuredAdapter); err != nil {
		return NewPluginError(ErrPluginInvalidResponse, err.Error(), "")
	}
	return nil
}
