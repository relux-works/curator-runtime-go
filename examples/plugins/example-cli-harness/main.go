// Command example-cli-harness is an out-of-tree standalone reference harness
// plugin implementing curator-harness-plugin/v1 (SPEC-005) with declarative
// acp/v1 structured_adapter support using ONLY public pkg/pluginsdk and
// pkg/bridges/acp.
package main

import (
	"context"
	"fmt"
	"os"
	"slices"

	"github.com/relux-works/curator-runtime-go/pkg/bridges/acp"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

const harnessID = "example-cli"

type exampleHarness struct{}

func targetBinary(cfg map[string]any) string {
	if v, ok := cfg["cli_binary"].(string); ok && v != "" {
		return v
	}
	return "/bin/echo"
}

func (exampleHarness) Manifest(context.Context) (pluginsdk.HarnessManifestResult, error) {
	sa, err := acp.BuildAdapter(acp.AdapterConfig{
		Argv:         []string{"example-cli", "--acp-stdio"},
		Capabilities: acp.DefaultCapabilities(),
	})
	if err != nil {
		return pluginsdk.HarnessManifestResult{}, err
	}
	return pluginsdk.HarnessManifestResult{
		ID:                       harnessID,
		DisplayName:              "Example External CLI Harness",
		Version:                  "1.0.0",
		SupportedWireProtocols:   []string{pluginsdk.WireOpenAIResponses, pluginsdk.WireAnthropicMessages, pluginsdk.WireOpenAIChat},
		SupportedModes:           []string{"interactive"},
		EffortTransport:          pluginsdk.EffortTransportFlag,
		Capabilities:             []string{"interactive", "resume", "structured_adapter_acp"},
		AllowedCredentialTargets: []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY"},
		StructuredAdapter:        sa,
	}, nil
}

func (exampleHarness) Probe(_ context.Context, req pluginsdk.HarnessProbePayload) (pluginsdk.HarnessProbeResult, error) {
	bin := targetBinary(req.Config)
	if err := pluginsdk.ValidateAbsCleanPath(bin); err != nil {
		return pluginsdk.HarnessProbeResult{
			Available: false,
			Status:    pluginsdk.ProbeUnavailable,
			Detail:    "configured cli_binary is not an absolute clean path",
		}, nil
	}
	if st, err := os.Stat(bin); err != nil || st.IsDir() {
		return pluginsdk.HarnessProbeResult{
			Available: false,
			Status:    pluginsdk.ProbeUnavailable,
			Binary:    bin,
			Detail:    "cli_binary not found on host",
		}, nil
	}
	return pluginsdk.HarnessProbeResult{
		Available:       true,
		Status:          pluginsdk.ProbeReady,
		Binary:          bin,
		DetectedVersion: "1.0.0",
		Detail:          "example-cli binary verified",
	}, nil
}

func (exampleHarness) PlanLaunch(_ context.Context, req pluginsdk.PlanLaunchPayload) (pluginsdk.PlanLaunchResult, error) {
	if req.Mode != "interactive" {
		return pluginsdk.PlanLaunchResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnsupportedMode, "only interactive mode is supported", "")
	}
	bin := targetBinary(req.Config)
	if err := pluginsdk.ValidateAbsCleanPath(bin); err != nil {
		return pluginsdk.PlanLaunchResult{}, pluginsdk.NewPluginError(pluginsdk.ErrLaunchBinaryUntrusted, err.Error(), "")
	}
	argv := []string{
		"--vendor", req.VendorDescriptor.VendorID,
		"--wire", req.VendorDescriptor.WireProtocol,
		"--model", req.Model,
	}
	if req.Effort != "" {
		argv = append(argv, "--effort", req.Effort)
	}
	if req.Permissions == "yolo" {
		argv = append(argv, "--yolo")
	}
	switch req.Resume.Mode {
	case "last":
		argv = append(argv, "--continue")
	case "id":
		argv = append(argv, "--resume", req.Resume.SessionID)
	}
	if len(req.VendorDescriptor.ExtraArgs) > 0 {
		argv = append(argv, req.VendorDescriptor.ExtraArgs...)
	}
	if len(req.ExtraArgs) > 0 {
		argv = append(argv, req.ExtraArgs...)
	}

	env := map[string]string{
		"EXAMPLE_CLI_VENDOR": req.VendorDescriptor.VendorID,
	}
	if req.VendorDescriptor.Endpoint != nil {
		env["EXAMPLE_CLI_BASE_URL"] = req.VendorDescriptor.Endpoint.BaseURL
	}
	sa, err := acp.BuildAdapter(acp.AdapterConfig{
		Argv:         []string{bin, "--acp-stdio", "--model", req.Model},
		Capabilities: acp.DefaultCapabilities(),
	})
	if err != nil {
		return pluginsdk.PlanLaunchResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginInvalidResponse, fmt.Sprintf("acp adapter: %v", err), "")
	}
	return pluginsdk.PlanLaunchResult{
		Harness:            harnessID,
		Binary:             bin,
		Argv:               argv,
		Env:                env,
		CredentialEnvNames: slices.Clone(req.VendorDescriptor.CredentialEnvNames),
		Model:              req.Model,
		PermissionMode:     req.Permissions,
		StructuredAdapter:  sa,
	}, nil
}

func main() {
	pluginsdk.RunHarnessMain(exampleHarness{})
}
