package runtimeusage

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/curator-runtime-go/pkg/extplugin"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

const shortSecretThreshold = 8

var (
	googleRefreshTokenRe = regexp.MustCompile(`(^|[^A-Za-z0-9+/=_-])1//0[A-Za-z0-9_-]{32,}`)
	googleAPIKeyRe       = regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)
	secretTokenPrefixRe  = regexp.MustCompile(`(?i)\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9_]{8,}|gho_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|xox[baprs]-[0-9A-Za-z-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,})`)
	authHeaderRe         = regexp.MustCompile(`(?i)\b(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*[:=]|\bbearer\s+\S+|\bbasic\s+[A-Za-z0-9+/=]{8,}`)
	secretAssignRe       = regexp.MustCompile(`(?i)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|session[_-]?token|password|passwd|secret|token|account_id|org_id)\s*[:=]\s*\S+`)
	pemPrivateKeyRe      = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	emailRe              = regexp.MustCompile(`[^\s]+@[^\s]+`)
	ipv4Re               = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Re               = regexp.MustCompile(`(?i)(?:\[[0-9a-f:]{2,}\]|(?:^|[\s("'=])(?:(?:[0-9a-f]{1,4}:){3,}[0-9a-f]{0,4}|[0-9a-f]{0,4}::[0-9a-f:]{1,39}))`)
	opaqueTokenRe        = regexp.MustCompile(`[A-Za-z0-9+/=_-]{20,}`)
)

// HasUnsafeChars reports whether s contains any C0/C1/DEL control char,
// Unicode format char (Cf, including bidi/zero-width/BOM), or U+2028/U+2029.
func HasUnsafeChars(s string) bool {
	return pluginsdk.HasUnsafeControlOrFormat(s)
}

// StripCombiningMarks removes all Unicode combining marks (Mn, Me, Mc).
func StripCombiningMarks(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.M, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ExpandSecretVariants builds exact match variants (raw, QueryEscape,
// Std/RawStd/URL/RawURL base64) for every non-empty forwarded secret and
// reports whether any forwarded secret is shorter than shortSecretThreshold.
func ExpandSecretVariants(secrets []string) ([]string, bool) {
	seen := map[string]struct{}{}
	variants := make([]string, 0, len(secrets)*6)
	hasShort := false
	add := func(v string) {
		if v == "" {
			return
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			variants = append(variants, v)
		}
	}
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if len(s) < shortSecretThreshold {
			hasShort = true
		}
		add(s)
		add(url.QueryEscape(s))
		add(base64.StdEncoding.EncodeToString([]byte(s)))
		add(base64.RawStdEncoding.EncodeToString([]byte(s)))
		add(base64.URLEncoding.EncodeToString([]byte(s)))
		add(base64.RawURLEncoding.EncodeToString([]byte(s)))
	}
	return variants, hasShort
}

// MatchesForwardedSecret checks whether s (raw OR after stripping Unicode
// combining marks) contains any forwarded secret variant.
func MatchesForwardedSecret(s string, variants []string) bool {
	if s == "" || len(variants) == 0 {
		return false
	}
	stripped := StripCombiningMarks(s)
	for _, v := range variants {
		if strings.Contains(s, v) || strings.Contains(stripped, v) {
			return true
		}
	}
	return false
}

// ContainsSecret detects known token families, credentials, cookies, emails,
// IP addresses, PEM headers, and path separators in untrusted output text.
func ContainsSecret(s string) bool {
	if s == "" {
		return false
	}
	if strings.ContainsAny(s, "/\\") {
		return true
	}
	return containsSecretNoPathCheck(s)
}

func containsSecretNoPathCheck(s string) bool {
	if s == "" {
		return false
	}
	stripped := StripCombiningMarks(s)
	for _, cand := range []string{s, stripped} {
		if googleRefreshTokenRe.MatchString(cand) ||
			googleAPIKeyRe.MatchString(cand) ||
			secretTokenPrefixRe.MatchString(cand) ||
			authHeaderRe.MatchString(cand) ||
			secretAssignRe.MatchString(cand) ||
			pemPrivateKeyRe.MatchString(cand) ||
			emailRe.MatchString(cand) ||
			ipv4Re.MatchString(cand) ||
			ipv6Re.MatchString(cand) {
			return true
		}
	}
	return false
}

// ContainsHighEntropyToken reports whether untrusted prose contains a 20+ char
// unbroken token mixing ASCII letters and digits (catching unprefixed secrets).
func ContainsHighEntropyToken(s string) bool {
	for _, cand := range []string{s, StripCombiningMarks(s)} {
		for _, tok := range opaqueTokenRe.FindAllString(cand, -1) {
			hasLetter, hasDigit := false, false
			for i := 0; i < len(tok); i++ {
				c := tok[i]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
					hasLetter = true
				} else if c >= '0' && c <= '9' {
					hasDigit = true
				}
			}
			if hasLetter && hasDigit {
				return true
			}
		}
	}
	return false
}

// SafeHomeDisplay validates that raw is cleanly ~-collapsed (`~` or `~/...`),
// free of control/format chars, free of traversal or backslashes, bounded to
// 256 runes, and free of secret patterns in every path segment.
func SafeHomeDisplay(raw string) string {
	if raw == "" || utf8.RuneCountInString(raw) > 256 || HasUnsafeChars(raw) {
		return ""
	}
	if strings.ContainsRune(raw, '\\') {
		return ""
	}
	if raw == "~" {
		return raw
	}
	if !strings.HasPrefix(raw, "~/") {
		return ""
	}
	rest := strings.TrimPrefix(raw, "~/")
	if rest == "" {
		return ""
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ""
		}
		if containsSecretNoPathCheck(seg) {
			return ""
		}
	}
	return raw
}

// AuditProviderUsage enforces the universal triple-layer privacy firewall across
// EVERY ProviderUsage row (both ok and non-ok). Any privacy or length violation
// reconstructs the row cleanly from trusted static fields (SPEC-006 CR-USAGE-007).
func AuditProviderUsage(p *ProviderUsage, secretVariants []string, hasShortSecret bool) {
	if p == nil {
		return
	}
	if hasShortSecret && p.Summary != "" {
		// Short forwarded secrets (<8 bytes) make substring matching ambiguous
		// against arbitrary prose; withhold untrusted summary cleanly.
		p.Summary = ""
	}

	badFreeText := func(s string, maxRunes int, checkEntropy bool) bool {
		if s == "" {
			return false
		}
		if utf8.RuneCountInString(s) > maxRunes || HasUnsafeChars(s) {
			return true
		}
		if ContainsSecret(s) || MatchesForwardedSecret(s, secretVariants) {
			return true
		}
		if checkEntropy && ContainsHighEntropyToken(s) {
			return true
		}
		return false
	}

	if p.HomeDisplay != "" {
		if SafeHomeDisplay(p.HomeDisplay) == "" || MatchesForwardedSecret(p.HomeDisplay, secretVariants) {
			reconstructPrivacyViolation(p)
			return
		}
	}
	if badFreeText(p.Plan, 64, false) ||
		badFreeText(p.Source, 64, false) ||
		badFreeText(p.Summary, 256, true) ||
		badFreeText(p.Hint, 256, false) {
		reconstructPrivacyViolation(p)
		return
	}
	if p.Credits != nil {
		if p.Credits.Unit == "" || badFreeText(p.Credits.Unit, 32, false) {
			reconstructPrivacyViolation(p)
			return
		}
	}
	for _, w := range p.Windows {
		if w.ID == "" ||
			badFreeText(w.ID, 64, false) ||
			badFreeText(w.Kind, 64, false) ||
			badFreeText(w.Label, 128, false) ||
			badFreeText(w.Pool, 128, false) ||
			badFreeText(w.WindowLabel, 32, false) {
			reconstructPrivacyViolation(p)
			return
		}
	}
}

func reconstructPrivacyViolation(p *ProviderUsage) {
	id := p.ID
	if !identRe.MatchString(id) {
		id = "redacted"
	}
	origin := p.Origin
	if origin != OriginBuiltin && origin != OriginPlugin {
		origin = OriginBuiltin
	}
	vendor := ""
	if identRe.MatchString(p.Vendor) {
		vendor = p.Vendor
	}
	harness := ""
	if identRe.MatchString(p.Harness) {
		harness = p.Harness
	}
	runtimeID := ""
	if identRe.MatchString(p.Runtime) {
		runtimeID = p.Runtime
	}
	account := ""
	if accountKeyRe.MatchString(p.Account) {
		account = p.Account
	}
	*p = ProviderUsage{
		ID:            id,
		Origin:        origin,
		Vendor:        vendor,
		Harness:       harness,
		Runtime:       runtimeID,
		Account:       account,
		Status:        StatusError,
		Authenticated: AuthUnknown,
		Stale:         false,
		Windows:       []UsageWindow{},
		ErrorCode:     "privacy_violation",
		Hint:          StaticHintForCode("privacy_violation"),
	}
}

// AuditReport re-audits every provider row in rep against collected forwarded
// secrets and secret patterns (invoked both before and after budget trimming).
func AuditReport(rep *UsageReport, secretVariants []string, hasShortSecret bool) {
	if rep == nil {
		return
	}
	for i := range rep.Providers {
		AuditProviderUsage(&rep.Providers[i], secretVariants, hasShortSecret)
	}
}

// StaticHintForCode returns a static, non-sensitive operator hint for a closed
// SPEC-006 error code. Raw stderr, Go OS errors, and plugin messages NEVER pass here.
func StaticHintForCode(code string) string {
	switch code {
	case "usage_unsupported":
		return "provider does not support read-only usage inspection"
	case "version_unsupported":
		return "install a supported CLI release within the verified major version window"
	case "capability_unsupported":
		return "installed CLI is missing required non-interactive usage flags"
	case "slash_unsupported":
		return "installed CLI does not support the non-interactive usage slash command"
	case "plan_not_ready":
		return "quota plan requires operator configuration before execution"
	case "unauthenticated":
		return "sign in to the provider CLI before querying quota"
	case "subscription_missing":
		return "sign in to an eligible subscription in the harness CLI"
	case "missing_auth_env":
		return "set and authorize the required vendor authentication environment variable"
	case "binary_not_found", "path_required":
		return "install the harness CLI binary on PATH"
	case "probe_timeout", "plugin_timeout":
		return "provider probe timed out; retry or raise --timeout"
	case "tool_release_undetected":
		return "verify the CLI responds cleanly to --version"
	case "no_observation":
		return "no usage observation recorded yet"
	case "exec_failed", "plugin_exec_failed":
		return "provider command failed to execute cleanly"
	case "plugin_disabled":
		return "enable the registered plugin in config.json"
	case "runtime_not_preflighted":
		return "harness preflight did not complete"
	case "privacy_violation":
		return "provider response rejected by privacy filter"
	case "protected_root", "symlink_limit", "binary_search_invalid", "binary_evidence_invalid", "home_invalid":
		return "binary or home path failed protected-root custody checks"
	case "response_too_large", "plugin_response_too_large":
		return "provider output exceeded the 1 MiB response limit"
	case "stderr_overflow", "plugin_stderr_too_large":
		return "provider stderr exceeded the bounded diagnostic limit"
	case "incompatible_harness":
		return "vendor plugin does not allow or support the selected harness"
	case "incompatible_vendor":
		return "harness plugin does not allow the selected vendor"
	case "plugin_hash_mismatch":
		return "plugin binary SHA-256 does not match registered pin"
	case "plugin_path_untrusted", "plugin_symlink_rejected", "plugin_permissions_untrusted", "plugin_hardlink_rejected", "plugin_binary_too_large":
		return "plugin binary failed file custody checks"
	case "unauthorized_auth_env":
		return "plugin requested an unauthorized authentication environment variable"
	case "model_turn_spent":
		return "usage probe unexpectedly reported model turn execution"
	case "home_mismatch":
		return "harness reported a configuration home different from the expected home"
	case "clock_skew":
		return "provider reported an observation timestamp too far in the future"
	default:
		return "provider quota read failed"
	}
}

// StaticCLIErrorMessage returns a closed static message for fatal pre-probe
// CLI errors so outer error envelopes never leak raw OS paths or plugin prose.
func StaticCLIErrorMessage(code string) string {
	switch code {
	case "invalid_flags":
		return "usage: curator-runtime usage [--vendor <id>] [--harness <id>] [--timeout <dur>] [--curator-home <dir>] [--json]"
	case "unknown_vendor":
		return "unknown vendor identifier"
	case "unknown_harness":
		return "unknown harness identifier"
	case "incompatible_filter":
		return "selected vendor and harness are incompatible"
	case "incompatible_harness":
		return "selected vendor plugin does not allow the selected harness"
	case "incompatible_vendor":
		return "selected harness plugin does not allow the selected vendor"
	case "protected_root":
		return "configuration, plugin, or scratch path collides with a protected harness home"
	case "plugin_hash_mismatch":
		return "registered plugin SHA-256 pin is invalid"
	case "plugin_path_untrusted", "plugin_symlink_rejected", "plugin_permissions_untrusted", "plugin_hardlink_rejected", "plugin_binary_too_large":
		return "configuration or plugin path failed custody validation"
	case "unauthorized_auth_env":
		return "configuration grants a forbidden authentication environment variable"
	default:
		return "unable to load authenticated runtime configuration"
	}
}

// MapBuiltInRefusal performs a total mapping from any providerquota or executor
// refusal code to a closed schema-valid (status, error_code) pair (SPEC-006 §4).
func MapBuiltInRefusal(reason string) (status, code string) {
	if validUnsupportedCodes[reason] {
		return StatusUnsupported, reason
	}
	if validUnauthenticatedCodes[reason] {
		return StatusUnauthenticated, reason
	}
	if validUnavailableCodes[reason] {
		return StatusUnavailable, reason
	}
	if validErrorCodes[reason] {
		return StatusError, reason
	}
	return StatusError, "read_failure"
}

// MapPluginError performs a total mapping from any extplugin/pluginsdk error
// to a closed schema-valid (status, error_code) pair, using schema-valid
// unavailable/plugin_exec_failed as its safe fallback (SPEC-006 §4).
func MapPluginError(err error) (status, code string) {
	if pe, ok := extplugin.AsPluginError(err); ok && pe != nil {
		c := pe.Code
		if validUnsupportedCodes[c] {
			return StatusUnsupported, c
		}
		if validUnauthenticatedCodes[c] {
			return StatusUnauthenticated, c
		}
		if validUnavailableCodes[c] {
			return StatusUnavailable, c
		}
		if validErrorCodes[c] {
			return StatusError, c
		}
	}
	return StatusUnavailable, pluginsdk.ErrPluginExecFailed
}
