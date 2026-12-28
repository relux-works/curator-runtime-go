// Package openaicompat provides reusable, validated ResolveOverlayResult
// builders for OpenAI-compatible external vendor proxies (SPEC-004).
package openaicompat

import (
	"fmt"
	"maps"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

// Config describes an OpenAI-compatible proxy endpoint for an external vendor plugin.
type Config struct {
	VendorID      string
	ProviderID    string
	BaseURL       string
	WireProtocol  string // defaults to pluginsdk.WireOpenAIResponses ("openai_responses" or "openai_chat")
	SourceAuthEnv string // operator-granted source env var name (optional for unauthenticated loopback)
	TargetAuthEnv string // defaults to "OPENAI_API_KEY" when SourceAuthEnv is non-empty
	Headers       map[string]string
	ExtraEnv      map[string]string
}

// BuildOverlay produces a validated ResolveOverlayResult carrying a typed
// EndpointSpec and credential reference names (never raw secret values).
func BuildOverlay(cfg Config, harness, model, modelWireID string) (pluginsdk.ResolveOverlayResult, error) {
	wp := cfg.WireProtocol
	if wp == "" {
		wp = pluginsdk.WireOpenAIResponses
	}
	if wp != pluginsdk.WireOpenAIResponses && wp != pluginsdk.WireOpenAIChat {
		return pluginsdk.ResolveOverlayResult{}, fmt.Errorf("openaicompat: unsupported wire_protocol %q", wp)
	}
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
		WireProtocol: wp,
		Endpoint:     ep,
	}
	if len(cfg.ExtraEnv) > 0 {
		out.Env = maps.Clone(cfg.ExtraEnv)
	}
	if cfg.SourceAuthEnv != "" {
		target := cfg.TargetAuthEnv
		if target == "" {
			target = "OPENAI_API_KEY"
		}
		out.CredentialEnvRefs = map[string]string{target: cfg.SourceAuthEnv}
	}
	return out, nil
}
