package bridges_test

import (
	"testing"

	"github.com/relux-works/curator-runtime-go/pkg/bridges/acp"
	claudebridge "github.com/relux-works/curator-runtime-go/pkg/bridges/claude"
	codexbridge "github.com/relux-works/curator-runtime-go/pkg/bridges/codex"
	openaicompat "github.com/relux-works/curator-runtime-go/pkg/bridges/openai_compat"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

func TestBridgeBuildersProduceValidatedOutputs(t *testing.T) {
	ov1, err := codexbridge.BuildOverlay(codexbridge.ProviderConfig{
		VendorID:      "acme-proxy",
		ProviderID:    "acme",
		BaseURL:       "http://127.0.0.1:18080/v1",
		SourceAuthEnv: "ACME_KEY",
	}, "codex_cli", "acme-fast", "acme-fast-v1")
	if err != nil {
		t.Fatalf("codex bridge: %v", err)
	}
	if err := pluginsdk.ValidateVendorOverlay(&ov1, "acme-proxy", "codex_cli", "acme-fast", pluginsdk.WireOpenAIResponses, true, []string{"ACME_KEY"}, nil); err != nil {
		t.Fatalf("validate codex bridge overlay: %v", err)
	}

	ov2, err := claudebridge.BuildOverlay(claudebridge.ProxyConfig{
		VendorID:      "acme-proxy",
		ProviderID:    "acme",
		BaseURL:       "https://proxy.example.com/v1",
		SourceAuthEnv: "ACME_KEY",
		UseAuthToken:  true,
	}, "claude_code", "acme-claude", "acme-claude-v1")
	if err != nil {
		t.Fatalf("claude bridge: %v", err)
	}
	if ov2.CredentialEnvRefs["ANTHROPIC_AUTH_TOKEN"] != "ACME_KEY" {
		t.Fatalf("expected ANTHROPIC_AUTH_TOKEN binding, got %+v", ov2.CredentialEnvRefs)
	}
	if err := pluginsdk.ValidateVendorOverlay(&ov2, "acme-proxy", "claude_code", "acme-claude", pluginsdk.WireAnthropicMessages, true, []string{"ACME_KEY"}, nil); err != nil {
		t.Fatalf("validate claude bridge overlay: %v", err)
	}

	if _, err := openaicompat.BuildOverlay(openaicompat.Config{
		VendorID:     "acme-proxy",
		ProviderID:   "acme",
		BaseURL:      "http://example.com/v1", // non-loopback http rejected
		WireProtocol: pluginsdk.WireOpenAIChat,
	}, "example-cli", "m1", "m1"); err == nil {
		t.Fatalf("expected non-loopback http URL to fail")
	}

	sa, err := acp.BuildAdapter(acp.AdapterConfig{Argv: []string{"/usr/local/bin/example-cli", "--acp"}})
	if err != nil {
		t.Fatalf("acp bridge: %v", err)
	}
	if err := acp.ValidateAdapter(sa); err != nil {
		t.Fatalf("acp validate: %v", err)
	}
}
