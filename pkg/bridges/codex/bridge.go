// Package codex provides reusable, validated ResolveOverlayResult builders for
// external vendor plugins targeting Codex-compatible harnesses (SPEC-004).
//
// This bridge emits ONLY typed EndpointSpec + CredentialEnvRefs (zero raw CLI
// flags), leaving argv construction exclusively to pkg/agentic/systems/codex.
package codex

import (
	openaicompat "github.com/relux-works/curator-runtime-go/pkg/bridges/openai_compat"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

// ProviderConfig describes a Codex-compatible custom vendor endpoint.
type ProviderConfig struct {
	VendorID      string
	ProviderID    string
	BaseURL       string
	WireProtocol  string // defaults to "openai_responses"
	SourceAuthEnv string
	Headers       map[string]string
	ExtraEnv      map[string]string
}

// BuildOverlay builds a validated Codex-compatible ResolveOverlayResult with
// zero raw extra_args (composed through pkg/agentic/systems/codex Args).
func BuildOverlay(cfg ProviderConfig, harness, model, modelWireID string) (pluginsdk.ResolveOverlayResult, error) {
	return openaicompat.BuildOverlay(openaicompat.Config{
		VendorID:      cfg.VendorID,
		ProviderID:    cfg.ProviderID,
		BaseURL:       cfg.BaseURL,
		WireProtocol:  cfg.WireProtocol,
		SourceAuthEnv: cfg.SourceAuthEnv,
		TargetAuthEnv: "OPENAI_API_KEY",
		Headers:       cfg.Headers,
		ExtraEnv:      cfg.ExtraEnv,
	}, harness, model, modelWireID)
}
