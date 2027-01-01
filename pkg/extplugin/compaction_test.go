package extplugin_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/relux-works/curator-runtime-go/pkg/extplugin"
	"github.com/relux-works/curator-runtime-go/pkg/launchspec"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"github.com/relux-works/curator-runtime-go/pkg/sessiondriver"
)

func TestQualifyHarnessCompactionAndExternalCapabilityToken(t *testing.T) {
	reg := &extplugin.EffectiveRegistry{
		Plugins: extplugin.PluginsConfig{
			Harnesses: map[string]extplugin.HarnessPluginEntry{
				"example-cli":  {Binary: "/usr/bin/true"},
				"disabled-cli": {Binary: "/usr/bin/true", Enabled: boolPtr(false)},
			},
		},
	}
	withCap := &pluginsdk.HarnessManifestResult{
		ID:                     "example-cli",
		DisplayName:            "Example CLI",
		Version:                "1.0.0",
		SupportedWireProtocols: []string{pluginsdk.WireOpenAIResponses},
		SupportedModes:         []string{"interactive"},
		EffortTransport:        pluginsdk.EffortTransportFlag,
		Capabilities:           []string{"interactive", pluginsdk.CapabilityContextCompactionNativeSlashV1},
	}
	withoutCap := &pluginsdk.HarnessManifestResult{
		ID:                     "example-cli",
		DisplayName:            "Example CLI",
		Version:                "1.0.0",
		SupportedWireProtocols: []string{pluginsdk.WireOpenAIResponses},
		SupportedModes:         []string{"interactive"},
		EffortTransport:        pluginsdk.EffortTransportFlag,
		Capabilities:           []string{"interactive"},
	}

	// 1. Built-in interactive native PTY -> native_slash; built-in headless managed -> session_rotate.
	got := reg.QualifyHarnessCompaction("agy", nil, "1.5.21", "interactive", "native", "auto", "antigravity.native-slash.v1", false)
	if got.Action != sessiondriver.CompactionNativeSlash || got.AdapterID != "antigravity.native-slash.v1" {
		t.Fatalf("built-in agy interactive = %+v", got)
	}
	got = reg.QualifyHarnessCompaction("codex_cli", nil, "0.179.0", "headless", "", "", "managed-headless.rotate.v1", true)
	if got.Action != sessiondriver.CompactionSessionRotate || got.AdapterID != "managed-headless.rotate.v1" {
		t.Fatalf("built-in codex headless = %+v", got)
	}

	// 2. External harness advertising context_compaction.native_slash.v1 with full trusted tuple -> native_slash.
	got = reg.QualifyHarnessCompaction("example-cli", withCap, "1.0.0", "interactive", "native", "auto", "example-cli.native-slash.v1", false)
	if got.Action != sessiondriver.CompactionNativeSlash || got.AdapterID != "example-cli.native-slash.v1" || got.VerifiedRelease != "1.0.0" {
		t.Fatalf("external example-cli interactive = %+v", got)
	}

	// 3. Token alone grants ZERO authority; disabled/unregistered/missing-token/headless/tmux/acp/wait_only/nil-manifest/nil-registry ALL fail closed.
	badCases := map[string]sessiondriver.CompactionDescriptor{
		"token_only_empty_adapter": reg.QualifyHarnessCompaction("example-cli", withCap, "1.0.0", "interactive", "native", "auto", "", false),
		"token_only_no_release":    reg.QualifyHarnessCompaction("example-cli", withCap, "", "interactive", "native", "auto", "example-cli.native-slash.v1", false),
		"external_without_token":   reg.QualifyHarnessCompaction("example-cli", withoutCap, "1.0.0", "interactive", "native", "auto", "example-cli.native-slash.v1", false),
		"external_headless":        reg.QualifyHarnessCompaction("example-cli", withCap, "1.0.0", "headless", "", "", "example-cli.native-slash.v1", true),
		"external_tmux":            reg.QualifyHarnessCompaction("example-cli", withCap, "1.0.0", "interactive", "tmux", "auto", "example-cli.native-slash.v1", false),
		"external_acp":             reg.QualifyHarnessCompaction("example-cli", withCap, "1.0.0", "interactive", "acp", "auto", "example-cli.native-slash.v1", false),
		"external_wait_only":       reg.QualifyHarnessCompaction("example-cli", withCap, "1.0.0", "interactive", "native", "wait_only", "example-cli.native-slash.v1", false),
		"external_nil_manifest":    reg.QualifyHarnessCompaction("example-cli", nil, "1.0.0", "interactive", "native", "auto", "example-cli.native-slash.v1", false),
		"external_disabled":        reg.QualifyHarnessCompaction("disabled-cli", withCap, "1.0.0", "interactive", "native", "auto", "example-cli.native-slash.v1", false),
		"external_unregistered":    reg.QualifyHarnessCompaction("other-cli", withCap, "1.0.0", "interactive", "native", "auto", "example-cli.native-slash.v1", false),
		"nil_registry_external":    (*extplugin.EffectiveRegistry)(nil).QualifyHarnessCompaction("example-cli", withCap, "1.0.0", "interactive", "native", "auto", "example-cli.native-slash.v1", false),
	}
	for name, res := range badCases {
		if res.Action != sessiondriver.CompactionUnsupported || res.Reason != sessiondriver.CompactionUnsupportedReason {
			t.Errorf("%s: expected unsupported, got %+v", name, res)
		}
	}
}

func TestResolveAndCompileIgnoresLaunchSpecCompactionAndAcceptsCapabilityToken(t *testing.T) {
	dir := makePrivateTempDir(t)
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	targetCLI, _ := writeExecutable(t, binDir, "example-target", "#!/bin/sh\necho ok\n", 0o700)
	harnessScript := `#!/bin/sh
req="$(cat)"
case "$req" in
  *'"op":"manifest"'*)
    printf '%s\n' '{"protocol":"curator-harness-plugin/v1","op":"manifest","ok":true,"result":{"id":"example-cli","display_name":"Example CLI","version":"1.0.0","supported_wire_protocols":["openai_responses"],"supported_modes":["interactive"],"effort_transport":"flag","capabilities":["interactive","context_compaction.native_slash.v1"],"allowed_credential_targets":["OPENAI_API_KEY"]}}'
    ;;
  *'"op":"plan_launch"'*)
    printf '{"protocol":"curator-harness-plugin/v1","op":"plan_launch","ok":true,"result":{"harness":"example-cli","binary":"` + targetCLI + `","argv":["--model","gpt-6-luna"],"env":{"EXAMPLE_FLAG":"1"},"model":"gpt-6-luna","permission_mode":"native"}}\n'
    ;;
  *)
    printf '{"protocol":"curator-harness-plugin/v1","op":"probe","ok":true,"result":{"available":true,"status":"ready","binary":"` + targetCLI + `"}}\n'
    ;;
esac
`
	hPath, hSHA := writeExecutable(t, binDir, "harness-plugin", harnessScript, 0o700)

	curHome := filepath.Join(dir, "curator-home")
	if err := os.MkdirAll(curHome, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgBytes, err := json.Marshal(map[string]any{
		"schema_version": 12,
		"plugins": map[string]any{
			"harnesses": map[string]any{
				"example-cli": map[string]any{
					"binary":                     hPath,
					"sha256":                     hSHA,
					"allowed_vendors":            []string{"openai"},
					"allowed_credential_targets": []string{"OPENAI_API_KEY"},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(curHome, "config.json"), cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := extplugin.LoadEffectiveRegistry(curHome, filepath.Join(dir, "no-sys.json"))
	if err != nil {
		t.Fatalf("LoadEffectiveRegistry: %v", err)
	}

	baseEnv := []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + dir}
	var specWithout, specWith launchspec.LaunchSpec
	if err := json.Unmarshal([]byte(`{"version":"launch-spec/v1","seat":"ext-1","harness":"example-cli","model":"gpt-6-luna","effort":"high","backend":"native","mode":"interactive"}`), &specWithout); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"version":"launch-spec/v1","seat":"ext-1","harness":"example-cli","model":"gpt-6-luna","effort":"high","backend":"native","mode":"interactive","compaction":{"policy":"manual","action":"native_slash","adapter_id":"example-cli.native-slash.v1","verified_release":"1.0.0"}}`), &specWith); err != nil {
		t.Fatal(err)
	}
	resA, err := reg.ResolveAndCompile(context.Background(), extplugin.CompileRequest{Spec: &specWithout, Env: baseEnv})
	if err != nil {
		t.Fatalf("ResolveAndCompile(without compaction): %v", err)
	}
	resB, err := reg.ResolveAndCompile(context.Background(), extplugin.CompileRequest{Spec: &specWith, Env: baseEnv})
	if err != nil {
		t.Fatalf("ResolveAndCompile(with compaction): %v", err)
	}
	if resA.Binary != resB.Binary || !slices.Equal(resA.Argv, resB.Argv) || !slices.Equal(resA.Env, resB.Env) || resA.Banner != resB.Banner {
		t.Fatalf("host-only compaction altered compile output:\nA=%+v\nB=%+v", resA, resB)
	}
}

func boolPtr(b bool) *bool { return &b }
