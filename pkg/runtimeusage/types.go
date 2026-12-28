// Package runtimeusage implements the consumer-owned, read-only live provider
// quota inspection engine, privacy firewall, and table formatter backing
// `curator-runtime usage` (SPEC-006 / curator-runtime-usage/v1).
package runtimeusage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/relux-works/curator-runtime-go/pkg/providerquota"
)

const (
	ProtocolVersion = "runtime-provider/v1"
	ProviderName    = "curator-runtime"
	SchemaV1        = "curator-runtime-usage/v1"

	MinTimeout     = 500 * time.Millisecond
	DefaultTimeout = 15 * time.Second
	MaxTimeout     = 60 * time.Second

	MaxProviders             = 64
	MaxWindowsPerProvider    = 64
	MaxConcurrentProbes      = 8
	MaxQuotaStdoutBytes      = 1024 * 1024 // 1 MiB
	MaxQuotaStderrDrainBytes = 1024 * 1024 // 1 MiB
	MaxPreflightVersionBytes = 64 * 1024   // 64 KiB
	MaxPreflightHelpBytes    = 1024 * 1024 // 1 MiB
	MaxPreflightStderrBytes  = 64 * 1024   // 64 KiB
	MaxUsageReportBytes      = 512 * 1024  // 512 KiB

	completeGrace = 1500 * time.Millisecond
	teardownGrace = 2 * time.Second
	id1AbortGrace = 500 * time.Millisecond
)

// Provider status enum values (SPEC-006 §2).
const (
	StatusOK              = "ok"
	StatusUnavailable     = "unavailable"
	StatusUnauthenticated = "unauthenticated"
	StatusUnsupported     = "unsupported"
	StatusError           = "error"
)

// Provider origin enum values.
const (
	OriginBuiltin = "builtin"
	OriginPlugin  = "plugin"
)

// Provider authentication enum values.
const (
	AuthYes     = "yes"
	AuthNo      = "no"
	AuthUnknown = "unknown"
)

// UsageReport is the closed top-level wire DTO for `curator-runtime usage --json`.
type UsageReport struct {
	Protocol    string          `json:"protocol"`
	Provider    string          `json:"provider"`
	Schema      string          `json:"schema"`
	GeneratedAt string          `json:"generated_at"`
	TimeoutMS   int64           `json:"timeout_ms"`
	Partial     bool            `json:"partial"`
	Truncated   bool            `json:"truncated"`
	Providers   []ProviderUsage `json:"providers"`
}

// ProviderUsage is one privacy-audited quota report entry.
type ProviderUsage struct {
	ID            string        `json:"id"`
	Origin        string        `json:"origin"`
	Vendor        string        `json:"vendor,omitempty"`
	Harness       string        `json:"harness,omitempty"`
	Runtime       string        `json:"runtime,omitempty"`
	Account       string        `json:"account,omitempty"`
	HomeDisplay   string        `json:"home_display,omitempty"`
	Status        string        `json:"status"`
	Authenticated string        `json:"authenticated"`
	Plan          string        `json:"plan,omitempty"`
	Source        string        `json:"source,omitempty"`
	Stale         bool          `json:"stale"`
	ObservedAt    string        `json:"observed_at,omitempty"`
	RetrievedAt   string        `json:"retrieved_at,omitempty"`
	TTLS          int           `json:"ttl_s,omitempty"`
	Summary       string        `json:"summary,omitempty"`
	Windows       []UsageWindow `json:"windows"`
	Credits       *UsageCredits `json:"credits,omitempty"`
	ErrorCode     string        `json:"error_code,omitempty"`
	Hint          string        `json:"hint,omitempty"`
}

// UsageWindow describes one provider quota window or model-pool bucket.
type UsageWindow struct {
	ID            string   `json:"id"`
	Kind          string   `json:"kind,omitempty"`
	Label         string   `json:"label,omitempty"`
	Pool          string   `json:"pool,omitempty"`
	WindowMinutes int      `json:"window_minutes,omitempty"`
	WindowLabel   string   `json:"window_label,omitempty"`
	UsedPct       *float64 `json:"used_pct,omitempty"`
	RemainingPct  *float64 `json:"remaining_pct,omitempty"`
	ResetAt       string   `json:"reset_at,omitempty"`
	ObservedAt    string   `json:"observed_at,omitempty"`
}

// UsageCredits carries optional credit balance metadata.
type UsageCredits struct {
	Balance   float64 `json:"balance"`
	Unit      string  `json:"unit"`
	Unlimited bool    `json:"unlimited"`
}

// Options configures a live UsageReport execution.
type Options struct {
	Vendor           string
	Harness          string
	Timeout          time.Duration
	CuratorHome      string
	SystemConfigPath string
	Env              []string
	Now              func() time.Time
	HostAuthPresent  map[string]bool
	execHooks        execHooks
}

// PreProbeError is a fatal pre-probe failure that exits the CLI with code 1 or 2.
type PreProbeError struct {
	Code     string
	Message  string
	ExitCode int
}

func (e *PreProbeError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

var (
	identRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	accountKeyRe = regexp.MustCompile(`^(?:[a-f0-9]{16}|runtime-[a-z0-9][a-z0-9_-]{0,63})$`)
	utcStampRe   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$`)
)

var validUnsupportedCodes = map[string]bool{
	"usage_unsupported":      true,
	"version_unsupported":    true,
	"capability_unsupported": true,
	"slash_unsupported":      true,
	"plan_not_ready":         true,
}

var validUnauthenticatedCodes = map[string]bool{
	"unauthenticated":      true,
	"subscription_missing": true,
	"missing_auth_env":     true,
}

var validUnavailableCodes = map[string]bool{
	"binary_not_found":        true,
	"path_required":           true,
	"probe_timeout":           true,
	"tool_release_undetected": true,
	"no_observation":          true,
	"exec_failed":             true,
	"plugin_disabled":         true,
	"plugin_timeout":          true,
	"plugin_exec_failed":      true,
	"runtime_not_preflighted": true,
}

var validErrorCodes = map[string]bool{
	"privacy_violation":            true,
	"protected_root":               true,
	"symlink_limit":                true,
	"binary_search_invalid":        true,
	"binary_evidence_invalid":      true,
	"home_invalid":                 true,
	"response_too_large":           true,
	"stderr_overflow":              true,
	"response_missing":             true,
	"payload_invalid":              true,
	"payload_missing":              true,
	"envelope_missing":             true,
	"model_turn_spent":             true,
	"home_mismatch":                true,
	"rpc_error":                    true,
	"limit_id_missing":             true,
	"limit_id_mismatch":            true,
	"percent_missing":              true,
	"lane_missing":                 true,
	"scope_invalid":                true,
	"zone_unknown":                 true,
	"reset_invalid":                true,
	"fraction_missing":             true,
	"command_invalid":              true,
	"window_invalid":               true,
	"out_of_range":                 true,
	"clock_skew":                   true,
	"key_mismatch":                 true,
	"schema_unsupported":           true,
	"state_invalid":                true,
	"source_invalid":               true,
	"ttl_invalid":                  true,
	"basis_required":               true,
	"failure_required":             true,
	"authentication_invalid":       true,
	"observation_mismatch":         true,
	"failure_history_invalid":      true,
	"digest_mismatch":              true,
	"read_time_required":           true,
	"incompatible_harness":         true,
	"incompatible_vendor":          true,
	"unknown_model":                true,
	"effort_invalid":               true,
	"plugin_hash_mismatch":         true,
	"plugin_path_untrusted":        true,
	"plugin_symlink_rejected":      true,
	"plugin_permissions_untrusted": true,
	"plugin_hardlink_rejected":     true,
	"plugin_binary_too_large":      true,
	"plugin_request_too_large":     true,
	"plugin_response_too_large":    true,
	"plugin_stderr_too_large":      true,
	"plugin_protocol_mismatch":     true,
	"plugin_invalid_response":      true,
	"unauthorized_auth_env":        true,
	"read_failure":                 true,
}

// ValidStatusErrorCode reports whether (status, code) belongs to the closed SPEC-006 enum.
func ValidStatusErrorCode(status, code string) bool {
	switch status {
	case StatusUnsupported:
		return validUnsupportedCodes[code]
	case StatusUnauthenticated:
		return validUnauthenticatedCodes[code]
	case StatusUnavailable:
		return validUnavailableCodes[code]
	case StatusError:
		return validErrorCodes[code]
	default:
		return false
	}
}

func sortUsageReport(rep *UsageReport) {
	if rep.Providers == nil {
		rep.Providers = []ProviderUsage{}
	}
	for i := range rep.Providers {
		if rep.Providers[i].Windows == nil {
			rep.Providers[i].Windows = []UsageWindow{}
		}
		sort.Slice(rep.Providers[i].Windows, func(a, b int) bool {
			wa, wb := rep.Providers[i].Windows[a], rep.Providers[i].Windows[b]
			if wa.ID != wb.ID {
				return wa.ID < wb.ID
			}
			if wa.Kind != wb.Kind {
				return wa.Kind < wb.Kind
			}
			if wa.Pool != wb.Pool {
				return wa.Pool < wb.Pool
			}
			return wa.Label < wb.Label
		})
	}
	sort.Slice(rep.Providers, func(i, j int) bool {
		return rep.Providers[i].ID < rep.Providers[j].ID
	})
}

func anyNonOKProvider(providers []ProviderUsage) bool {
	for _, p := range providers {
		if p.Status != StatusOK {
			return true
		}
	}
	return false
}

// EncodeUsageJSONLine encodes rep identically to cmd/curator-runtime's writeJSON
// (SetEscapeHTML(false) + single trailing '\n').
func EncodeUsageJSONLine(rep *UsageReport) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EnforceUsageReportBudget enforces independent cardinality bounds (<= 64
// providers, <= 64 windows/provider), deterministic tail trimming, exact
// 512 KiB newline-framed JSON cap, and post-trim privacy re-audit (SPEC-006 CR-USAGE-002 #7).
func EnforceUsageReportBudget(rep *UsageReport, auditFn func(*UsageReport)) {
	sortUsageReport(rep)

	// 1. Independent array bounds (tail trim after canonical sort).
	if len(rep.Providers) > MaxProviders {
		rep.Providers = rep.Providers[:MaxProviders]
		rep.Truncated = true
	}
	for i := range rep.Providers {
		if len(rep.Providers[i].Windows) > MaxWindowsPerProvider {
			rep.Providers[i].Windows = rep.Providers[i].Windows[:MaxWindowsPerProvider]
			rep.Truncated = true
		}
	}
	if auditFn != nil {
		auditFn(rep)
	}
	rep.Partial = rep.Truncated || anyNonOKProvider(rep.Providers)

	if raw, err := EncodeUsageJSONLine(rep); err == nil && len(raw) <= MaxUsageReportBytes {
		return
	}

	// 2. Framed byte budget exceeded: mark truncated & partial FIRST so size
	// measurements reflect exact final flags.
	rep.Truncated = true
	rep.Partial = true

	// Phase 1: strip optional verbose text fields while preserving timestamps/staleness.
	for i := range rep.Providers {
		rep.Providers[i].Hint = ""
		rep.Providers[i].Summary = ""
		rep.Providers[i].HomeDisplay = ""
	}
	if raw, err := EncodeUsageJSONLine(rep); err == nil && len(raw) <= MaxUsageReportBytes {
		finalizeAfterTrim(rep, auditFn)
		return
	}

	// Phase 2: binary-search total surviving windows (trimming from the tail
	// deterministically in O(log W) JSON encodes instead of O(W^2)).
	totalWindows := 0
	for i := range rep.Providers {
		totalWindows += len(rep.Providers[i].Windows)
	}
	if totalWindows > 0 {
		origWindows := make([][]UsageWindow, len(rep.Providers))
		for i := range rep.Providers {
			origWindows[i] = rep.Providers[i].Windows
		}
		applyWindowBudget := func(budget int) {
			rem := budget
			for i := range rep.Providers {
				if rem <= 0 {
					rep.Providers[i].Windows = []UsageWindow{}
					continue
				}
				if len(origWindows[i]) <= rem {
					rep.Providers[i].Windows = origWindows[i]
					rem -= len(origWindows[i])
				} else {
					rep.Providers[i].Windows = origWindows[i][:rem]
					rem = 0
				}
			}
		}
		lo, hi := 0, totalWindows
		for lo < hi {
			mid := (lo + hi + 1) / 2
			applyWindowBudget(mid)
			if raw, err := EncodeUsageJSONLine(rep); err == nil && len(raw) <= MaxUsageReportBytes {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		applyWindowBudget(lo)
		if raw, err := EncodeUsageJSONLine(rep); err == nil && len(raw) <= MaxUsageReportBytes {
			finalizeAfterTrim(rep, auditFn)
			return
		}
	}

	// Phase 3: binary-search surviving providers from the tail until within exact framed cap.
	if len(rep.Providers) > 0 {
		origProvs := rep.Providers
		lo, hi := 0, len(origProvs)
		for lo < hi {
			mid := (lo + hi + 1) / 2
			rep.Providers = origProvs[:mid]
			if raw, err := EncodeUsageJSONLine(rep); err == nil && len(raw) <= MaxUsageReportBytes {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		rep.Providers = origProvs[:lo]
	}
	finalizeAfterTrim(rep, auditFn)
}

func finalizeAfterTrim(rep *UsageReport, auditFn func(*UsageReport)) {
	if auditFn != nil {
		auditFn(rep)
	}
	rep.Partial = rep.Truncated || anyNonOKProvider(rep.Providers)
	for len(rep.Providers) > 0 {
		raw, err := EncodeUsageJSONLine(rep)
		if err == nil && len(raw) <= MaxUsageReportBytes {
			break
		}
		rep.Providers = rep.Providers[:len(rep.Providers)-1]
		rep.Truncated = true
		rep.Partial = true
	}
}

// ValidateUsageReport enforces all SPEC-006 semantic and cross-field invariants
// beyond JSON Schema (unique IDs, sorted order, valid calendar timestamps,
// finite floats, clock tolerance, exact biconditional partial, and framed size).
func ValidateUsageReport(rep UsageReport, now time.Time) error {
	if rep.Protocol != ProtocolVersion || rep.Provider != ProviderName || rep.Schema != SchemaV1 {
		return fmt.Errorf("invalid report protocol/provider/schema header")
	}
	if rep.TimeoutMS < MinTimeout.Milliseconds() || rep.TimeoutMS > MaxTimeout.Milliseconds() {
		return fmt.Errorf("timeout_ms %d out of bounds", rep.TimeoutMS)
	}
	genAt, err := parseStrictUTCTimestamp(rep.GeneratedAt)
	if err != nil {
		return fmt.Errorf("invalid generated_at: %w", err)
	}
	clockRef := genAt
	if rep.Providers == nil {
		return fmt.Errorf("providers must not be nil")
	}
	if len(rep.Providers) > MaxProviders {
		return fmt.Errorf("providers count %d exceeds %d", len(rep.Providers), MaxProviders)
	}
	wantPartial := rep.Truncated || anyNonOKProvider(rep.Providers)
	if rep.Partial != wantPartial {
		return fmt.Errorf("partial=%v disagrees with truncated=%v / provider statuses", rep.Partial, rep.Truncated)
	}
	seenID := make(map[string]bool, len(rep.Providers))
	for i, p := range rep.Providers {
		if !identRe.MatchString(p.ID) {
			return fmt.Errorf("invalid provider id %q", p.ID)
		}
		if seenID[p.ID] {
			return fmt.Errorf("duplicate provider id %q", p.ID)
		}
		seenID[p.ID] = true
		if i > 0 && rep.Providers[i-1].ID > p.ID {
			return fmt.Errorf("providers not sorted by id (%q > %q)", rep.Providers[i-1].ID, p.ID)
		}
		if p.Origin != OriginBuiltin && p.Origin != OriginPlugin {
			return fmt.Errorf("invalid origin %q for %q", p.Origin, p.ID)
		}
		if p.Vendor != "" && !identRe.MatchString(p.Vendor) {
			return fmt.Errorf("invalid vendor %q", p.Vendor)
		}
		if p.Harness != "" && !identRe.MatchString(p.Harness) {
			return fmt.Errorf("invalid harness %q", p.Harness)
		}
		if p.Runtime != "" && !identRe.MatchString(p.Runtime) {
			return fmt.Errorf("invalid runtime %q", p.Runtime)
		}
		if p.Account != "" && !accountKeyRe.MatchString(p.Account) {
			return fmt.Errorf("invalid account %q", p.Account)
		}
		if p.HomeDisplay != "" && SafeHomeDisplay(p.HomeDisplay) == "" {
			return fmt.Errorf("unsafe home_display for %q", p.ID)
		}
		if p.Authenticated != AuthYes && p.Authenticated != AuthNo && p.Authenticated != AuthUnknown {
			return fmt.Errorf("invalid authenticated %q", p.Authenticated)
		}
		if p.Windows == nil || len(p.Windows) > MaxWindowsPerProvider {
			return fmt.Errorf("invalid windows slice for %q", p.ID)
		}
		if err := checkSafeBound(p.Plan, 64, "plan"); err != nil {
			return err
		}
		if err := checkSafeBound(p.Source, 64, "source"); err != nil {
			return err
		}
		if err := checkSafeBound(p.Summary, 256, "summary"); err != nil {
			return err
		}
		if err := checkSafeBound(p.Hint, 256, "hint"); err != nil {
			return err
		}
		if p.ObservedAt != "" {
			obs, err := parseStrictUTCTimestamp(p.ObservedAt)
			if err != nil {
				return fmt.Errorf("invalid observed_at for %q: %w", p.ID, err)
			}
			if obs.After(clockRef.Add(providerquota.ClockTolerance)) {
				return fmt.Errorf("observed_at clock skew for %q", p.ID)
			}
		}
		if p.RetrievedAt != "" {
			if _, err := parseStrictUTCTimestamp(p.RetrievedAt); err != nil {
				return fmt.Errorf("invalid retrieved_at for %q: %w", p.ID, err)
			}
		}
		if p.TTLS != 0 && (p.TTLS < 1 || p.TTLS > 86400) {
			return fmt.Errorf("invalid ttl_s %d for %q", p.TTLS, p.ID)
		}
		switch p.Status {
		case StatusOK:
			if p.ErrorCode != "" || p.Hint != "" {
				return fmt.Errorf("ok provider %q must omit error_code and hint", p.ID)
			}
		case StatusUnsupported, StatusUnauthenticated, StatusUnavailable, StatusError:
			if !ValidStatusErrorCode(p.Status, p.ErrorCode) {
				return fmt.Errorf("invalid error_code %q for status %q on %q", p.ErrorCode, p.Status, p.ID)
			}
			if len(p.Windows) != 0 || p.Credits != nil || p.Summary != "" {
				return fmt.Errorf("non-ok provider %q must omit windows, credits, and summary", p.ID)
			}
		default:
			return fmt.Errorf("invalid status %q for %q", p.Status, p.ID)
		}
		if p.Credits != nil {
			if math.IsNaN(p.Credits.Balance) || math.IsInf(p.Credits.Balance, 0) || p.Credits.Balance < 0 {
				return fmt.Errorf("invalid credits balance for %q", p.ID)
			}
			if p.Credits.Unit == "" || checkSafeBound(p.Credits.Unit, 32, "credits.unit") != nil {
				return fmt.Errorf("invalid credits unit for %q", p.ID)
			}
		}
		for wi, w := range p.Windows {
			if w.ID == "" || checkSafeBound(w.ID, 64, "window.id") != nil {
				return fmt.Errorf("invalid window id on %q", p.ID)
			}
			if err := checkSafeBound(w.Kind, 64, "window.kind"); err != nil {
				return err
			}
			if err := checkSafeBound(w.Label, 128, "window.label"); err != nil {
				return err
			}
			if err := checkSafeBound(w.Pool, 128, "window.pool"); err != nil {
				return err
			}
			if err := checkSafeBound(w.WindowLabel, 32, "window.window_label"); err != nil {
				return err
			}
			if w.WindowMinutes < 0 {
				return fmt.Errorf("negative window_minutes on %q", p.ID)
			}
			if w.UsedPct != nil {
				if math.IsNaN(*w.UsedPct) || math.IsInf(*w.UsedPct, 0) || *w.UsedPct < 0 {
					return fmt.Errorf("invalid used_pct on %q", p.ID)
				}
				if *w.UsedPct > 100 && w.RemainingPct != nil {
					return fmt.Errorf("over-quota window on %q must omit remaining_pct", p.ID)
				}
			}
			if w.RemainingPct != nil {
				if math.IsNaN(*w.RemainingPct) || math.IsInf(*w.RemainingPct, 0) || *w.RemainingPct < 0 || *w.RemainingPct > 100 {
					return fmt.Errorf("invalid remaining_pct on %q", p.ID)
				}
			}
			if w.ResetAt != "" {
				if _, err := parseStrictUTCTimestamp(w.ResetAt); err != nil {
					return fmt.Errorf("invalid window reset_at on %q: %w", p.ID, err)
				}
			}
			if w.ObservedAt != "" {
				wObs, err := parseStrictUTCTimestamp(w.ObservedAt)
				if err != nil {
					return fmt.Errorf("invalid window observed_at on %q: %w", p.ID, err)
				}
				if wObs.After(clockRef.Add(providerquota.ClockTolerance)) {
					return fmt.Errorf("window observed_at clock skew on %q", p.ID)
				}
			}
			if wi > 0 {
				prev := p.Windows[wi-1]
				if prev.ID > w.ID || (prev.ID == w.ID && prev.Kind > w.Kind) || (prev.ID == w.ID && prev.Kind == w.Kind && prev.Pool > w.Pool) {
					return fmt.Errorf("windows not sorted on %q", p.ID)
				}
			}
		}
	}
	raw, err := EncodeUsageJSONLine(&rep)
	if err != nil {
		return err
	}
	if len(raw) > MaxUsageReportBytes {
		return fmt.Errorf("framed report size %d exceeds %d", len(raw), MaxUsageReportBytes)
	}
	return nil
}

func checkSafeBound(s string, maxRunes int, name string) error {
	if s == "" {
		return nil
	}
	if utf8.RuneCountInString(s) > maxRunes || HasUnsafeChars(s) {
		return fmt.Errorf("field %s violates length or control-char bounds", name)
	}
	return nil
}

var strictRFC3339Re = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$`)

func parseStrictUTCTimestamp(s string) (time.Time, error) {
	if !utcStampRe.MatchString(s) {
		return time.Time{}, fmt.Errorf("not canonical UTC RFC 3339: %q", s)
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	if t.Year() < 1 || t.Year() > 9999 {
		return time.Time{}, fmt.Errorf("UTC timestamp year out of 4-digit range: %q", s)
	}
	return t, nil
}

func formatUTC(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func formatStrictUTC(t time.Time) (string, error) {
	u := t.UTC()
	if u.Year() < 1 || u.Year() > 9999 {
		return "", fmt.Errorf("timestamp year %d out of 4-digit UTC range", u.Year())
	}
	out := u.Format(time.RFC3339Nano)
	if !utcStampRe.MatchString(out) {
		return "", fmt.Errorf("formatted timestamp not canonical UTC: %q", out)
	}
	return out, nil
}

func normalizeRFC3339UTC(raw string) (string, error) {
	if !strictRFC3339Re.MatchString(raw) {
		return "", fmt.Errorf("not strict RFC 3339: %q", raw)
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return "", err
	}
	return formatStrictUTC(parsed)
}
