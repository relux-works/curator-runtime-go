// Package claude provides reusable, validated ResolveOverlayResult builders for
// external vendor plugins targeting Anthropic Messages / Claude-compatible
// harnesses (SPEC-004).
//
// This bridge emits ONLY typed EndpointSpec + CredentialEnvRefs (zero raw CLI
// flags and zero raw secret values), leaving argv and environment policy
// exclusively to pkg/agentic/systems/claude.
package claude

import (
	"maps"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

// ProxyConfig describes an Anthropic-Messages-compatible custom vendor endpoint.
type ProxyConfig struct {
	VendorID       string
	ProviderID     string
	BaseURL        string
	SourceAuthEnv  string
	UseAuthToken   bool // binds ANTHROPIC_AUTH_TOKEN instead of ANTHROPIC_API_KEY
	Headers        map[string]string
	ExtraEnv       map[string]string
}

// BuildOverlay builds a validated Anthropic-Messages ResolveOverlayResult with
// zero raw extra_args (composed through pkg/agentic/systems/claude ChildEnv).
func BuildOverlay(cfg ProxyConfig, harness, model, modelWireID string) (pluginsdk.ResolveOverlayResult, error) {
	if modelWireID == "" {
		modelWireID = model
	}
	ep := &pluginsdk.EndpointSpec{
		ProviderID: cfg.ProviderID,
		BaseURL:    cfg.BaseURL,
	}
	if len(cfg.Headers) > 0 {
		ep.Headers = maps.Clone(cfg.Headers)
	}
	if err := pluginsdk.ValidateEndpoint(ep); err != nil {
		return pluginsdk.ResolveOverlayResult{}, err
	}
	out := pluginsdk.ResolveOverlayResult{
		VendorID:     cfg.VendorID,
		Harness:      harness,
		Model:        model,
		ModelWireID:  modelWireID,
		WireProtocol: pluginsdk.WireAnthropicMessages,
		Endpoint:     ep,
	}
	if len(cfg.ExtraEnv) > 0 {
		out.Env = maps.Clone(cfg.ExtraEnv)
	}
	if cfg.SourceAuthEnv != "" {
		target := "ANTHROPIC_API_KEY"
		if cfg.UseAuthToken {
			target = "ANTHROPIC_AUTH_TOKEN"
		}
		out.CredentialEnvRefs = map[string]string{target: cfg.SourceAuthEnv}
	}
	return out, nil
}
