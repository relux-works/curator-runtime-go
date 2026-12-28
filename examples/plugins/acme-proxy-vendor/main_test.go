package main

import (
	"context"
	"testing"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

func TestAcmeVendorSelfTest(t *testing.T) {
	ctx := context.Background()
	if err := pluginsdk.SelfTestVendor(ctx, acmeVendor{}, map[string]any{"base_url": "http://127.0.0.1:18080/v1"}, "codex_cli", true, nil); err != nil {
		t.Fatalf("SelfTestVendor(codex_cli) failed: %v", err)
	}
	if err := pluginsdk.SelfTestVendor(ctx, acmeVendor{}, map[string]any{"base_url": "https://proxy.example.com/v1"}, "claude_code", true, nil); err != nil {
		t.Fatalf("SelfTestVendor(claude_code) failed: %v", err)
	}
	if err := pluginsdk.SelfTestVendor(ctx, acmeVendor{}, map[string]any{"base_url": "http://127.0.0.1:18080/v1"}, "example-cli", false, []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY"}); err != nil {
		t.Fatalf("SelfTestVendor(example-cli) failed: %v", err)
	}
}
