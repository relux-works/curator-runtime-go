package claude

import (
	"fmt"
	"sort"
	"strings"

	"github.com/relux-works/curator-runtime-go/pkg/agentic"
)

func hasReservedClaudeOverlayEnv(ep *agentic.ExternalProviderOverlay) bool {
	for k := range ep.Env {
		switch k {
		case sessionMarkerEnv, "CLAUDE_CONFIG_DIR", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS", "PATH", "HOME":
			return true
		}
	}
	for _, k := range ep.EnvUnset {
		switch k {
		case "CLAUDE_CONFIG_DIR", "ANTHROPIC_BASE_URL", "PATH", "HOME":
			return true
		}
	}
	return false
}

// ValidateExternalProvider enforces Claude's wire protocol and environment
// conflict rules for external vendor overlays (SPEC-004 Q2).
func (*System) ValidateExternalProvider(req agentic.LaunchRequest, mode agentic.LaunchMode) error {
	ep := req.ExternalProvider
	if ep == nil {
		return nil
	}
	if mode != agentic.LaunchModeInteractive {
		return fmt.Errorf("%w: external provider overlay requires interactive mode", agentic.ErrExternalProviderInvalid)
	}
	if ep.WireProtocol != "anthropic_messages" {
		return fmt.Errorf("%w: unsupported Claude wire protocol %q", agentic.ErrExternalProviderInvalid, ep.WireProtocol)
	}
	if hasReservedClaudeOverlayEnv(ep) {
		return fmt.Errorf("%w: external provider overlay references reserved Claude env key", agentic.ErrExternalProviderInvalid)
	}
	return nil
}

// MandatoryEnvUnset reports Claude's planner-owned parent session marker
// removal so external launchers never allow passable CLAUDECODE to survive.
func (*System) MandatoryEnvUnset() []string {
	return []string{sessionMarkerEnv}
}

func formatAnthropicCustomHeaders(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+": "+headers[k])
	}
	return strings.Join(lines, "\n")
}
