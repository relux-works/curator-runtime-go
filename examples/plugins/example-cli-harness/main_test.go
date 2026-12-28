package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

func TestExampleHarnessSelfTest(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "mock-cli")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatalf("write mock binary: %v", err)
	}
	ctx := context.Background()
	cfg := map[string]any{"cli_binary": bin}
	// Q3: built-in vendor descriptor
	if err := pluginsdk.SelfTestHarness(ctx, exampleHarness{}, cfg, pluginsdk.VendorDescriptor{
		VendorID:           "openai",
		Origin:             "builtin",
		WireProtocol:       pluginsdk.WireOpenAIResponses,
		ModelWireID:        "gpt-6-luna",
		CredentialEnvNames: []string{"OPENAI_API_KEY"},
	}); err != nil {
		t.Fatalf("SelfTestHarness(Q3) failed: %v", err)
	}
	// Q4: external vendor descriptor
	if err := pluginsdk.SelfTestHarness(ctx, exampleHarness{}, cfg, pluginsdk.VendorDescriptor{
		VendorID:           "acme-proxy",
		Origin:             "plugin",
		WireProtocol:       pluginsdk.WireOpenAIResponses,
		ModelWireID:        "acme-fast-2026",
		Endpoint:           &pluginsdk.EndpointSpec{ProviderID: "acme", BaseURL: "http://127.0.0.1:18080/v1"},
		CredentialEnvNames: []string{"OPENAI_API_KEY"},
	}); err != nil {
		t.Fatalf("SelfTestHarness(Q4) failed: %v", err)
	}
}
