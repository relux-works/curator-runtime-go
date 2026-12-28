package agentic

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ExternalProviderOverlay carries a validated external vendor endpoint and
// non-secret environment overlay into a supporting built-in harness planner
// (SPEC-004 Quadrant 2) so the owning harness's Args, ChildEnv, permission,
// and managed-launch policies govern the final LaunchPlan.
type ExternalProviderOverlay struct {
	ProviderID   string
	BaseURL      string
	WireProtocol string
	EnvKey       string
	HTTPHeaders  map[string]string
	Env          map[string]string
	EnvUnset     []string
}

// PermissionsPolicy carries the operator's effective permission posture and
// system-lock bit independently of CuratorContext so callers without a full
// fragment still enforce locked-native refusals through BuildPlan.
type PermissionsPolicy struct {
	Mode   PermissionMode
	Locked bool
}

// ExternalProviderValidator is an optional contract implemented by built-in
// systems that accept ExternalProviderOverlay. BuildPlan refuses ExternalProvider
// on any system not implementing this interface before binary resolution.
type ExternalProviderValidator interface {
	ValidateExternalProvider(LaunchRequest, LaunchMode) error
}

// EnvUnsetProvider is an optional contract reporting mandatory planner-owned
// environment removals (for example Claude's CLAUDECODE) so external launchers
// composing fresh child environments apply planner removals deterministically.
type EnvUnsetProvider interface {
	MandatoryEnvUnset() []string
}

var (
	// ErrExternalProviderUnsupported is returned when an external vendor overlay
	// targets a built-in harness that does not implement ExternalProviderValidator.
	ErrExternalProviderUnsupported = errors.New("agentic: system does not support external vendor provider overlays")
	// ErrExternalProviderInvalid is returned when an external vendor overlay is
	// malformed, conflicts with another route, or violates harness policy.
	ErrExternalProviderInvalid = errors.New("agentic: external vendor provider overlay invalid")
	// ErrPermissionPolicyLocked is returned when an operator requests yolo
	// permission mode while PermissionsPolicy is locked to native.
	ErrPermissionPolicyLocked = errors.New("agentic: permission mode is locked by policy")
)

var (
	extProviderIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	extEnvKeyRe     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	extHeaderNameRe = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]+$`)
)

func isValidExternalBaseURL(raw string) bool {
	if len(raw) < 10 || len(raw) > 512 || strings.TrimSpace(raw) != raw {
		return false
	}
	if strings.ContainsAny(raw, "\x00\r\n\t ") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		ip := net.ParseIP(strings.Trim(u.Hostname(), "[]"))
		return ip != nil && ip.IsLoopback()
	default:
		return false
	}
}

func isValidExternalProviderID(id string) bool {
	return extProviderIDRe.MatchString(id) && id != "curator-gateway" && !strings.HasPrefix(id, "local-")
}

func isValidExternalHeaders(headers map[string]string) bool {
	if len(headers) > 16 {
		return false
	}
	for k, v := range headers {
		if len(k) == 0 || len(k) > 64 || !extHeaderNameRe.MatchString(k) {
			return false
		}
		switch strings.ToLower(k) {
		case "authorization", "proxy-authorization", "cookie", "host", "content-length", "transfer-encoding", "connection", "x-api-key":
			return false
		}
		if len(v) == 0 || len(v) > 1024 || strings.IndexFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return false
		}
	}
	return true
}

func isValidExternalEnv(envKey string, env map[string]string, envUnset []string) bool {
	if envKey != "" && !extEnvKeyRe.MatchString(envKey) {
		return false
	}
	if len(env) > 32 || len(envUnset) > 32 {
		return false
	}
	for k, v := range env {
		if !extEnvKeyRe.MatchString(k) || len(v) > 4096 || strings.ContainsRune(v, '\x00') || slices.Contains(envUnset, k) {
			return false
		}
	}
	for _, k := range envUnset {
		if !extEnvKeyRe.MatchString(k) {
			return false
		}
	}
	return true
}

// ValidateExternalBaseURL admits only https:// URLs or literal loopback
// http://127.0.0.1 / http://[::1] URLs with zero userinfo, query, fragment,
// or control characters.
func ValidateExternalBaseURL(raw string) error {
	if !isValidExternalBaseURL(raw) {
		return fmt.Errorf("%w: invalid base_url %q", ErrExternalProviderInvalid, raw)
	}
	return nil
}

// ValidateExternalProviderOverlay checks structural invariants common to every
// built-in harness accepting an ExternalProviderOverlay.
func ValidateExternalProviderOverlay(ep *ExternalProviderOverlay) error {
	if ep == nil {
		return nil
	}
	if !isValidExternalProviderID(ep.ProviderID) {
		return fmt.Errorf("%w: invalid provider_id %q", ErrExternalProviderInvalid, ep.ProviderID)
	}
	if err := ValidateExternalBaseURL(ep.BaseURL); err != nil {
		return err
	}
	if !isValidExternalHeaders(ep.HTTPHeaders) {
		return fmt.Errorf("%w: invalid http headers", ErrExternalProviderInvalid)
	}
	if !isValidExternalEnv(ep.EnvKey, ep.Env, ep.EnvUnset) {
		return fmt.Errorf("%w: invalid external overlay env", ErrExternalProviderInvalid)
	}
	return nil
}

func mergeEnvUnset(parts ...[]string) []string {
	var out []string
	for _, list := range parts {
		for _, k := range list {
			k = strings.TrimSpace(k)
			if k == "" || slices.Contains(out, k) {
				continue
			}
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// UnsetEnvValue removes every entry matching key= from env without setting
// an empty placeholder value.
func UnsetEnvValue(env []string, key string) []string {
	if len(env) == 0 || key == "" {
		return env
	}
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
