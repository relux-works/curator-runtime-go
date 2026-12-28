// Command acme-proxy-vendor is an out-of-tree standalone reference vendor
// plugin implementing curator-vendor-plugin/v1 (SPEC-004) in ~80 LOC using ONLY
// public pkg/pluginsdk and pkg/bridges/{codex,claude,openai_compat}.
package main

import (
	"context"
	"fmt"

	claudebridge "github.com/relux-works/curator-runtime-go/pkg/bridges/claude"
	codexbridge "github.com/relux-works/curator-runtime-go/pkg/bridges/codex"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

const (
	vendorID    = "acme-proxy"
	authEnvName = "ACME_PROXY_API_KEY"
)

type acmeVendor struct{}

func (acmeVendor) Manifest(context.Context) (pluginsdk.VendorManifestResult, error) {
	return pluginsdk.VendorManifestResult{
		ID:                  vendorID,
		DisplayName:         "Acme Proxy Gateway",
		Version:             "1.0.0",
		WireProtocols:       []string{pluginsdk.WireOpenAIResponses, pluginsdk.WireAnthropicMessages},
		CompatibleHarnesses: []string{"codex_cli", "claude_code", "example-cli"},
		AuthEnvVars:         []string{authEnvName},
		DefaultModel:        "acme-fast",
		Models: []pluginsdk.VendorModelSpec{
			{
				ID:                  "acme-fast",
				DisplayName:         "Acme Fast (Responses)",
				WireProtocol:        pluginsdk.WireOpenAIResponses,
				ContextWindow:       128000,
				EffortSupport:       pluginsdk.EffortSupportOptional,
				EffortVocabulary:    []string{"low", "medium", "high"},
				CompatibleHarnesses: []string{"codex_cli", "example-cli"},
				Tiers:               []string{"fast", "mid"},
			},
			{
				ID:                  "acme-claude",
				DisplayName:         "Acme Claude Proxy (Messages)",
				WireProtocol:        pluginsdk.WireAnthropicMessages,
				ContextWindow:       200000,
				EffortSupport:       pluginsdk.EffortSupportRequired,
				EffortVocabulary:    []string{"low", "medium", "high", "max"},
				CompatibleHarnesses: []string{"claude_code", "example-cli"},
				Tiers:               []string{"heavy", "flagship"},
			},
		},
		SupportsUsage: false,
	}, nil
}

func (acmeVendor) Probe(_ context.Context, req pluginsdk.VendorProbePayload) (pluginsdk.VendorProbeResult, error) {
	if !req.AuthPresent[authEnvName] {
		return pluginsdk.VendorProbeResult{
			Available:      false,
			Status:         pluginsdk.ProbeDegraded,
			MissingAuthEnv: []string{authEnvName},
			Detail:         "set ACME_PROXY_API_KEY and grant it in plugins.vendors.acme-proxy.allowed_auth_env",
		}, nil
	}
	return pluginsdk.VendorProbeResult{
		Available: true,
		Status:    pluginsdk.ProbeReady,
		Detail:    "acme-proxy credentials present",
	}, nil
}

func (acmeVendor) ResolveOverlay(_ context.Context, req pluginsdk.ResolveOverlayPayload) (pluginsdk.ResolveOverlayResult, error) {
	baseURL := "http://127.0.0.1:18080/v1"
	if v, ok := req.Config["base_url"].(string); ok && v != "" {
		baseURL = v
	}
	sourceAuth := ""
	for _, k := range req.AllowedAuthEnv {
		if k == authEnvName {
			sourceAuth = authEnvName
			break
		}
	}
	switch req.Model {
	case "acme-fast":
		return codexbridge.BuildOverlay(codexbridge.ProviderConfig{
			VendorID:      vendorID,
			ProviderID:    "acme",
			BaseURL:       baseURL,
			WireProtocol:  pluginsdk.WireOpenAIResponses,
			SourceAuthEnv: sourceAuth,
			Headers:       map[string]string{"X-Acme-Route": "responses"},
		}, req.Harness, req.Model, "acme-fast-2026")
	case "acme-claude":
		return claudebridge.BuildOverlay(claudebridge.ProxyConfig{
			VendorID:      vendorID,
			ProviderID:    "acme",
			BaseURL:       baseURL,
			SourceAuthEnv: sourceAuth,
			Headers:       map[string]string{"X-Acme-Route": "messages"},
		}, req.Harness, req.Model, "acme-claude-2026")
	default:
		return pluginsdk.ResolveOverlayResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnknownModel, fmt.Sprintf("unknown model %q", req.Model), "")
	}
}

func (acmeVendor) Usage(context.Context, pluginsdk.VendorUsagePayload) (pluginsdk.VendorUsageResult, error) {
	return pluginsdk.VendorUsageResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUsageUnsupported, "usage probe not supported", "")
}

func main() {
	pluginsdk.RunVendorMain(acmeVendor{})
}
