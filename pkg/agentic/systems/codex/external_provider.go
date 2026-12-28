package codex

import (
	"fmt"
	"sort"
	"strings"

	"github.com/relux-works/curator-runtime-go/pkg/agentic"
)

func hasReservedCodexOverlayEnv(ep *agentic.ExternalProviderOverlay) bool {
	for k := range ep.Env {
		if k == "CODEX_HOME" || k == "PATH" || k == "HOME" {
			return true
		}
	}
	for _, k := range ep.EnvUnset {
		if k == "CODEX_HOME" || k == "PATH" || k == "HOME" {
			return true
		}
	}
	return false
}

// ValidateExternalProvider enforces Codex's route exclusivity, wire protocol,
// and native-argument conflict rules for external vendor overlays (SPEC-004 Q2).
func (*System) ValidateExternalProvider(req agentic.LaunchRequest, mode agentic.LaunchMode) error {
	ep := req.ExternalProvider
	if ep == nil {
		return nil
	}
	if mode != agentic.LaunchModeInteractive {
		return fmt.Errorf("%w: external provider overlay requires interactive mode", agentic.ErrExternalProviderInvalid)
	}
	if req.LocalProvider != nil || req.CodexGateway != nil || req.CodexRemoteClient != nil || !req.Network.IsZero() {
		return fmt.Errorf("%w: external provider overlay conflicts with another Codex route", agentic.ErrExternalProviderInvalid)
	}
	if ep.WireProtocol != "openai_responses" && ep.WireProtocol != "openai_chat" {
		return fmt.Errorf("%w: unsupported Codex wire protocol %q", agentic.ErrExternalProviderInvalid, ep.WireProtocol)
	}
	if hasReservedCodexOverlayEnv(ep) {
		return fmt.Errorf("%w: external provider overlay references reserved Codex env key", agentic.ErrExternalProviderInvalid)
	}
	if selectsExternalProviderOverride(req.NativeArgs) {
		return fmt.Errorf("%w: native args may not override model_provider or model_providers", agentic.ErrExternalProviderInvalid)
	}
	return nil
}

// MandatoryEnvUnset reports Codex's parent-runtime environment markers stripped
// from every child environment.
func (*System) MandatoryEnvUnset() []string {
	return append([]string(nil), runtimeEnvKeys...)
}

func selectsExternalProviderOverride(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		var value string
		var isCfg bool
		switch {
		case arg == "-c" || arg == "--config":
			if i+1 < len(args) {
				value, isCfg = args[i+1], true
			}
			i++
		case strings.HasPrefix(arg, "--config="):
			value, isCfg = strings.TrimPrefix(arg, "--config="), true
		case strings.HasPrefix(arg, "-c") && !strings.HasPrefix(arg, "--"):
			value, isCfg = strings.TrimPrefix(strings.TrimPrefix(arg, "-c"), "="), true
		}
		if !isCfg {
			continue
		}
		key, _, _ := strings.Cut(value, "=")
		top, _, _ := strings.Cut(strings.TrimLeft(key, " \t"), ".")
		switch strings.Trim(top, " \t\"'") {
		case "model_provider", "model_providers":
			return true
		}
	}
	return false
}

func renderExternalProviderArgs(ep *agentic.ExternalProviderOverlay) []string {
	wireAPI := "responses"
	if ep.WireProtocol == "openai_chat" {
		wireAPI = "chat"
	}
	parts := []string{
		fmt.Sprintf("name=%q", ep.ProviderID),
		fmt.Sprintf("base_url=%q", ep.BaseURL),
		fmt.Sprintf("wire_api=%q", wireAPI),
	}
	if ep.EnvKey != "" {
		parts = append(parts, fmt.Sprintf("env_key=%q", ep.EnvKey))
	} else {
		parts = append(parts, "requires_openai_auth=false")
	}
	if len(ep.HTTPHeaders) > 0 {
		keys := make([]string, 0, len(ep.HTTPHeaders))
		for k := range ep.HTTPHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		hdrs := make([]string, 0, len(keys))
		for _, k := range keys {
			hdrs = append(hdrs, fmt.Sprintf("%q=%q", k, ep.HTTPHeaders[k]))
		}
		parts = append(parts, "http_headers={"+strings.Join(hdrs, ",")+"}")
	}
	encoded := "{" + strings.Join(parts, ",") + "}"
	return []string{
		"-c", "model_providers." + ep.ProviderID + "=" + encoded,
		"-c", "model_provider=" + fmt.Sprintf("%q", ep.ProviderID),
	}
}
