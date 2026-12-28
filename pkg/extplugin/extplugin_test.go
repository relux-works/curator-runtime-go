package extplugin_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/extplugin"
	"github.com/relux-works/curator-runtime-go/pkg/interactiverun"
	"github.com/relux-works/curator-runtime-go/pkg/launchspec"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"

	_ "github.com/relux-works/curator-runtime-go/pkg/agentic/systems/claude"
	_ "github.com/relux-works/curator-runtime-go/pkg/agentic/systems/codex"
	_ "github.com/relux-works/curator-runtime-go/pkg/vendorplugin/vendors/anthropic"
	_ "github.com/relux-works/curator-runtime-go/pkg/vendorplugin/vendors/moonshot"
	_ "github.com/relux-works/curator-runtime-go/pkg/vendorplugin/vendors/openai"
)

func writeExecutable(t *testing.T, dir, name, script string, mode os.FileMode) (string, string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), mode); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	sum := sha256.Sum256([]byte(script))
	return p, hex.EncodeToString(sum[:])
}

func makePrivateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	return dir
}

func vendorFixtureScript() string {
	return `#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '%s\n' '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"acme-proxy","display_name":"Acme Proxy","version":"1.0.0","wire_protocols":["openai_responses","anthropic_messages"],"compatible_harnesses":["codex_cli","claude_code","example-cli"],"auth_env_vars":["ACME_API_KEY"],"default_model":"acme-fast","models":[{"id":"acme-fast","display_name":"Acme Fast","wire_protocol":"openai_responses","context_window":128000,"effort_support":"optional","effort_vocabulary":["low","medium","high"],"compatible_harnesses":["codex_cli","example-cli"],"tiers":["fast"]},{"id":"acme-claude","display_name":"Acme Claude","wire_protocol":"anthropic_messages","context_window":200000,"effort_support":"required","effort_vocabulary":["low","high"],"compatible_harnesses":["claude_code","example-cli"],"tiers":["heavy"]}],"supports_usage":false}}'
    ;;
  *'"op":"probe"'*)
    case "$req" in
      *'"ACME_API_KEY":true'*)
        printf '%s\n' '{"protocol":"curator-vendor-plugin/v1","op":"probe","ok":true,"result":{"available":true,"status":"ready","detail":"ok"}}'
        ;;
      *)
        printf '%s\n' '{"protocol":"curator-vendor-plugin/v1","op":"probe","ok":true,"result":{"available":false,"status":"degraded","missing_auth_env":["ACME_API_KEY"],"detail":"missing"}}'
        ;;
    esac
    ;;
  *'"op":"resolve_overlay"'*)
    case "$req" in
      *'"model":"acme-claude"'*)
        h="claude_code"
        case "$req" in *'"harness":"example-cli"'*) h="example-cli" ;; esac
        printf '{"protocol":"curator-vendor-plugin/v1","op":"resolve_overlay","ok":true,"result":{"vendor_id":"acme-proxy","harness":"%s","model":"acme-claude","model_wire_id":"acme-claude-v1","wire_protocol":"anthropic_messages","endpoint":{"provider_id":"acme","base_url":"http://127.0.0.1:18080/v1","headers":{"X-Acme":"1"}},"credential_env_refs":{"ANTHROPIC_API_KEY":"ACME_API_KEY"}}}\n' "$h"
        ;;
      *)
        h="codex_cli"
        case "$req" in *'"harness":"example-cli"'*) h="example-cli" ;; esac
        printf '{"protocol":"curator-vendor-plugin/v1","op":"resolve_overlay","ok":true,"result":{"vendor_id":"acme-proxy","harness":"%s","model":"acme-fast","model_wire_id":"acme-fast-v1","wire_protocol":"openai_responses","endpoint":{"provider_id":"acme","base_url":"http://127.0.0.1:18080/v1","headers":{"X-Acme":"1"}},"credential_env_refs":{"OPENAI_API_KEY":"ACME_API_KEY"}}}\n' "$h"
        ;;
    esac
    ;;
  *)
    printf '%s\n' '{"protocol":"curator-vendor-plugin/v1","op":"unknown","ok":false,"error":{"code":"plugin_protocol_mismatch","message":"bad op"}}'
    exit 1
    ;;
esac
`
}

func harnessFixtureScript(targetCLI string) string {
	return fmt.Sprintf(`#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '%%s\n' '{"protocol":"curator-harness-plugin/v1","op":"manifest","ok":true,"result":{"id":"example-cli","display_name":"Example CLI","version":"1.0.0","supported_wire_protocols":["openai_responses","anthropic_messages"],"supported_modes":["interactive"],"effort_transport":"flag","capabilities":["interactive"],"allowed_credential_targets":["OPENAI_API_KEY","ANTHROPIC_API_KEY"],"structured_adapter":{"protocol":"acp/v1","argv":["%s","--acp"],"capabilities":["streaming"]}}}'
    ;;
  *'"op":"probe"'*)
    printf '%%s\n' '{"protocol":"curator-harness-plugin/v1","op":"probe","ok":true,"result":{"available":true,"status":"ready","binary":"%s","detected_version":"1.0.0"}}'
    ;;
  *'"op":"plan_launch"'*)
    # Fail closed if raw secret value ever leaked into plan_launch stdin!
    case "$req" in *'SUPER_SECRET_TOKEN_VALUE'*) exit 99 ;; esac
    model=$(printf '%%s' "$req" | sed -n 's/.*"model":"\([^"]*\)".*/\1/p')
    perm=$(printf '%%s' "$req" | sed -n 's/.*"permissions":"\([^"]*\)".*/\1/p')
    cred=""
    case "$req" in
      *'"OPENAI_API_KEY"'*) cred=',"credential_env_names":["OPENAI_API_KEY"]' ;;
      *'"ANTHROPIC_API_KEY"'*) cred=',"credential_env_names":["ANTHROPIC_API_KEY"]' ;;
    esac
    printf '{"protocol":"curator-harness-plugin/v1","op":"plan_launch","ok":true,"result":{"harness":"example-cli","binary":"%s","argv":["--model","%%s"],"env":{"EXAMPLE_FLAG":"1"}%%s,"model":"%%s","permission_mode":"%%s","structured_adapter":{"protocol":"acp/v1","argv":["%s","--acp"],"capabilities":["streaming"]}}}\n' "$model" "$cred" "$model" "$perm"
    ;;
  *)
    exit 1
    ;;
esac
`, targetCLI, targetCLI, targetCLI, targetCLI)
}

func TestBinaryCustodyRefusalsAndStaleDeadPIDSweep(t *testing.T) {
	dir := makePrivateTempDir(t)
	home := filepath.Join(dir, "curator-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	bin, digest := writeExecutable(t, dir, "plug", "#!/bin/sh\necho ok\n", 0o700)

	// 1. Positive + staging sweep: ONLY dead PID AND mtime > 60s is removed (P1-8).
	stageDir := filepath.Join(home, ".plugin-exec")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatalf("mkdir stage: %v", err)
	}
	oldTime := time.Now().Add(-120 * time.Second)
	liveOld := filepath.Join(stageDir, fmt.Sprintf("exec-%d-liveold.bin", os.Getppid()))
	if err := os.WriteFile(liveOld, []byte("live"), 0o700); err != nil {
		t.Fatalf("write liveOld: %v", err)
	}
	if err := os.Chtimes(liveOld, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes liveOld: %v", err)
	}
	deadFresh := filepath.Join(stageDir, "exec-999999-deadfresh.bin")
	if err := os.WriteFile(deadFresh, []byte("fresh"), 0o700); err != nil {
		t.Fatalf("write deadFresh: %v", err)
	}
	deadOld := filepath.Join(stageDir, "exec-999999-deadold.bin")
	if err := os.WriteFile(deadOld, []byte("stale"), 0o700); err != nil {
		t.Fatalf("write deadOld: %v", err)
	}
	if err := os.Chtimes(deadOld, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes deadOld: %v", err)
	}
	staged, err := extplugin.VerifyAndStageBinary(home, bin, digest)
	if err != nil {
		t.Fatalf("expected valid staging, got %v", err)
	}
	staged.Cleanup()
	if _, err := os.Stat(liveOld); err != nil {
		t.Fatalf("expected live-PID old staged file %s to be preserved, got %v", liveOld, err)
	}
	if _, err := os.Stat(deadFresh); err != nil {
		t.Fatalf("expected dead-PID fresh staged file %s to be preserved, got %v", deadFresh, err)
	}
	if _, err := os.Stat(deadOld); !os.IsNotExist(err) {
		t.Fatalf("expected dead-PID stale (>60s) binary %s to be swept", deadOld)
	}

	// 2. Hash mismatch
	if _, err := extplugin.VerifyAndStageBinary(home, bin, strings.Repeat("0", 64)); err == nil {
		t.Fatalf("expected hash mismatch failure")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginHashMismatch {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginHashMismatch, err)
	}

	// 3. Symlink binary rejected
	link := filepath.Join(dir, "plug-link")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := extplugin.VerifyAndStageBinary(home, link, digest); err == nil {
		t.Fatalf("expected symlink failure")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginSymlinkRejected {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginSymlinkRejected, err)
	}

	// 4. Hardlink binary rejected (nlink == 2)
	hard := filepath.Join(dir, "plug-hard")
	if err := os.Link(bin, hard); err != nil {
		t.Fatalf("hardlink: %v", err)
	}
	if _, err := extplugin.VerifyAndStageBinary(home, bin, digest); err == nil {
		t.Fatalf("expected hardlink nlink=2 failure")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginHardlinkRejected {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginHardlinkRejected, err)
	}
	_ = os.Remove(hard)

	// 5. Group/world-writable binary rejected
	if err := os.Chmod(bin, 0o757); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := extplugin.VerifyAndStageBinary(home, bin, digest); err == nil {
		t.Fatalf("expected writable binary failure")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginPermissionsUntrust {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginPermissionsUntrust, err)
	}
}

func TestSubprocessTimeoutOverflowAndRequestCap(t *testing.T) {
	dir := makePrivateTempDir(t)
	home := filepath.Join(dir, "curator-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}

	slowBin, slowSum := writeExecutable(t, dir, "slow", "#!/bin/sh\nsleep 5\n", 0o700)
	loudOutBin, loudOutSum := writeExecutable(t, dir, "loudout", "#!/bin/sh\ndd if=/dev/zero bs=1024 count=1100 2>/dev/null | tr '\\0' 'a'\n", 0o700)
	loudErrBin, loudErrSum := writeExecutable(t, dir, "louderr", "#!/bin/sh\ndd if=/dev/zero bs=1024 count=80 2>/dev/null | tr '\\0' 'e' >&2\nexit 1\n", 0o700)

	one := 1
	cfg := map[string]any{
		"schema_version": 12,
		"plugins": map[string]any{
			"vendors": map[string]any{
				"slow-plug": map[string]any{"binary": slowBin, "sha256": slowSum, "timeout_seconds": one},
				"loud-out":  map[string]any{"binary": loudOutBin, "sha256": loudOutSum, "timeout_seconds": 5},
				"loud-err":  map[string]any{"binary": loudErrBin, "sha256": loudErrSum, "timeout_seconds": 5},
			},
		},
	}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(home, "config.json"), raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	reg, err := extplugin.LoadEffectiveRegistry(home, filepath.Join(dir, "absent-sys.json"))
	if err != nil {
		t.Fatalf("load registry: %v", err)
	}

	if _, err := reg.CallVendorManifest(context.Background(), "slow-plug"); err == nil {
		t.Fatalf("expected timeout")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginTimeout {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginTimeout, err)
	}
	if _, err := reg.CallVendorManifest(context.Background(), "loud-out"); err == nil {
		t.Fatalf("expected stdout overflow")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginResponseTooLarge {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginResponseTooLarge, err)
	}
	if _, err := reg.CallVendorManifest(context.Background(), "loud-err"); err == nil {
		t.Fatalf("expected stderr overflow")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginStderrTooLarge {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginStderrTooLarge, err)
	}
}

func TestFourQuadrantResolutionPermissionsAndGuideBounds(t *testing.T) {
	dir := makePrivateTempDir(t)
	home := filepath.Join(dir, "curator-home")
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}

	// Fake codex, claude, kimi, and target CLI binaries in private binDir
	writeExecutable(t, binDir, "codex", "#!/bin/sh\necho codex 0.179.0\n", 0o700)
	writeExecutable(t, binDir, "claude", "#!/bin/sh\necho 2.1.274\n", 0o700)
	writeExecutable(t, binDir, "kimi", "#!/bin/sh\necho 2.8.1\n", 0o700)
	targetCLI, _ := writeExecutable(t, binDir, "example-cli-bin", "#!/bin/sh\necho ok\n", 0o700)

	vBin, vSum := writeExecutable(t, dir, "acme-vendor", vendorFixtureScript(), 0o700)
	hBin, hSum := writeExecutable(t, dir, "example-harness", harnessFixtureScript(targetCLI), 0o700)

	cfg := map[string]any{
		"schema_version": 12,
		"plugins": map[string]any{
			"vendors": map[string]any{
				"acme-proxy": map[string]any{
					"binary":           vBin,
					"sha256":           vSum,
					"allowed_auth_env": []string{"ACME_API_KEY"},
				},
			},
			"harnesses": map[string]any{
				"example-cli": map[string]any{
					"binary":                     hBin,
					"sha256":                     hSum,
					"allowed_credential_targets": []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY"},
				},
			},
			"bindings": map[string]any{
				"example-cli": map[string]any{
					"default_vendor": "openai",
				},
			},
		},
	}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(home, "config.json"), raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	reg, err := extplugin.LoadEffectiveRegistry(home, filepath.Join(dir, "absent-sys.json"))
	if err != nil {
		t.Fatalf("load registry: %v", err)
	}

	// Verify P0-1 expected_plugins_sha256 preimage match & drift refusal
	if err := reg.VerifyExpectedDigest(reg.PluginsSHA256); err != nil {
		t.Fatalf("expected matching digest to succeed, got %v", err)
	}
	if err := reg.VerifyExpectedDigest(strings.Repeat("a", 64)); err == nil {
		t.Fatalf("expected config_preimage_changed on digest mismatch")
	}

	ctx := context.Background()
	baseEnv := []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + dir}
	t.Setenv("ACME_API_KEY", "SUPER_SECRET_TOKEN_VALUE")

	// Q1: built-in opaque model with slash (kimi-code/k3-256k) MUST stay verbatim!
	q1, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID: "kimi_code",
		Model: "kimi-code/k3-256k",
		Env:   baseEnv,
	})
	if err != nil {
		t.Fatalf("Q1 kimi-code/k3-256k failed: %v", err)
	}
	if !slices.Contains(q1.Argv, "kimi-code/k3-256k") {
		t.Fatalf("expected verbatim kimi-code/k3-256k in argv, got %v", q1.Argv)
	}

	// Q2a: PluginVendor (acme-proxy) x BuiltInHarness (codex_cli) through codex Args!
	q2Codex, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID:          "codex_cli",
		Model:          "acme-proxy/acme-fast",
		Effort:         "high",
		Env:            baseEnv,
		AuthEnvPresent: map[string]bool{"ACME_API_KEY": true},
	})
	if err != nil {
		t.Fatalf("Q2 codex_cli failed: %v", err)
	}
	if !slices.Contains(q2Codex.Argv, `model_provider="acme"`) {
		t.Fatalf("expected Codex Args to emit model_provider=\"acme\", got %v", q2Codex.Argv)
	}
	if len(q2Codex.CredentialBindings) != 1 || q2Codex.CredentialBindings[0].SourceEnv != "ACME_API_KEY" || q2Codex.CredentialBindings[0].TargetEnv != "OPENAI_API_KEY" {
		t.Fatalf("unexpected Q2 credential bindings: %+v", q2Codex.CredentialBindings)
	}
	// Q2 locked-native refusal (P0-3!)
	if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID:             "codex_cli",
		Model:             "acme-proxy/acme-fast",
		PermissionMode:    "yolo",
		PermissionsPolicy: &agentic.PermissionsPolicy{Mode: agentic.PermissionModeNative, Locked: true},
		Env:               baseEnv,
		ToolRelease:       "0.179.0",
	}); !errors.Is(err, interactiverun.ErrPermissionLocked) {
		t.Fatalf("expected locked-native refusal on Q2 yolo, got %v", err)
	}

	// Q2b: PluginVendor (acme-proxy) x BuiltInHarness (claude_code) + CLAUDECODE env_unset (P1-10!)
	q2Claude, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID:          "claude_code",
		Model:          "acme-proxy/acme-claude",
		Effort:         "high",
		Env:            append(slices.Clone(baseEnv), "CLAUDECODE=1"),
		AuthEnvPresent: map[string]bool{"ACME_API_KEY": true},
	})
	if err != nil {
		t.Fatalf("Q2 claude_code failed: %v", err)
	}
	if q2Claude.EnvOverlay["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:18080/v1" {
		t.Fatalf("expected ANTHROPIC_BASE_URL in Claude env_overlay, got %+v", q2Claude.EnvOverlay)
	}
	if !slices.Contains(q2Claude.EnvUnset, "CLAUDECODE") {
		t.Fatalf("expected planner-owned CLAUDECODE in EnvUnset, got %v", q2Claude.EnvUnset)
	}

	// Q3: BuiltInVendor (openai via default_vendor) x PluginHarness (example-cli)
	q3, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		Spec: &launchspec.LaunchSpec{
			Version:     launchspec.CurrentVersion,
			Seat:        "ext-q3",
			Harness:     "example-cli",
			Model:       "gpt-6-luna",
			Effort:      "high",
			Permissions: "native",
		},
		Env: baseEnv,
	})
	if err != nil {
		t.Fatalf("Q3 failed: %v", err)
	}
	if q3.Home != "" || q3.Binary != targetCLI || q3.StructuredAdapter == nil || q3.StructuredAdapter.Protocol != pluginsdk.ACPProtocolV1 {
		t.Fatalf("unexpected Q3 result: %+v", q3)
	}
	if len(q3.CredentialBindings) != 1 || q3.CredentialBindings[0].VendorOrigin != "builtin" || q3.CredentialBindings[0].SourceEnv != "OPENAI_API_KEY" {
		t.Fatalf("unexpected Q3 credential bindings: %+v", q3.CredentialBindings)
	}

	// Q4: PluginVendor (acme-proxy) x PluginHarness (example-cli) — fixture exits 99 if secret leaks!
	q4, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID:          "example-cli",
		Model:          "acme-proxy/acme-fast",
		Effort:         "medium",
		Env:            baseEnv,
		AuthEnvPresent: map[string]bool{"ACME_API_KEY": true},
	})
	if err != nil {
		t.Fatalf("Q4 failed: %v", err)
	}
	if len(q4.CredentialBindings) != 1 || q4.CredentialBindings[0].SourceEnv != "ACME_API_KEY" || q4.CredentialBindings[0].TargetEnv != "OPENAI_API_KEY" {
		t.Fatalf("unexpected Q4 credential bindings: %+v", q4.CredentialBindings)
	}

	// External harness headless & acp MUST fail closed with unsupported_mode; unknown backend stays ErrInvalidSpec
	for _, tc := range []struct {
		name string
		spec *launchspec.LaunchSpec
	}{
		{"headless", &launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "bad", Harness: "example-cli", Mode: launchspec.ModeHeadless}},
		{"acp", &launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "bad", Harness: "example-cli", Backend: "acp"}},
	} {
		if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{Spec: tc.spec, Env: baseEnv}); err == nil {
			t.Fatalf("%s: expected unsupported_mode refusal on external harness", tc.name)
		} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrUnsupportedMode {
			t.Fatalf("%s: expected %s, got %v", tc.name, pluginsdk.ErrUnsupportedMode, err)
		}
	}
	if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		Spec: &launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "bad", Harness: "example-cli", Backend: "bogus"},
		Env:  baseEnv,
	}); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for bogus backend on external harness, got %v", err)
	}

	// Merged Guide Report (probed, <= 512 KiB, tags builtin & plugin)
	rep := reg.BuildGuideReport(ctx, true, map[string]bool{"ACME_API_KEY": true}, 10000)
	if !rep.Probed || len(rep.Vendors) == 0 || len(rep.Harnesses) == 0 {
		t.Fatalf("unexpected guide report: %+v", rep)
	}
	if _, err := pluginsdk.EncodeBoundedJSON(&rep, extplugin.MaxGuideReportBytes); err != nil {
		t.Fatalf("guide report exceeded 512 KiB cap: %v", err)
	}
	foundAcme := false
	for _, v := range rep.Vendors {
		if v.ID == "acme-proxy" && v.Origin == "plugin" && v.Status == pluginsdk.ProbeReady {
			foundAcme = true
		}
	}
	if !foundAcme {
		t.Fatalf("expected probed ready acme-proxy plugin vendor in guide report, got %+v", rep.Vendors)
	}
}

func TestGuideReport512KiBTruncationAndRequestTooLargeAndCollisions(t *testing.T) {
	dir := makePrivateTempDir(t)
	home := filepath.Join(dir, "curator-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}

	// Build 10 vendor plugins each emitting 128 max-width models (~650 KiB combined > 512 KiB!)
	var models []pluginsdk.VendorModelSpec
	for i := 0; i < 128; i++ {
		models = append(models, pluginsdk.VendorModelSpec{
			ID:                  fmt.Sprintf("model-%03d-%s", i, strings.Repeat("x", 110)),
			DisplayName:         fmt.Sprintf("Display %03d %s", i, strings.Repeat("y", 110)),
			WireProtocol:        pluginsdk.WireOpenAIResponses,
			EffortSupport:       pluginsdk.EffortSupportOptional,
			EffortVocabulary:    []string{"minimal", "low", "medium", "high", "xhigh", "max"},
			CompatibleHarnesses: []string{"codex_cli", "claude_code"},
			Tiers:               []string{"lead", "flagship", "heavy", "mid", "fast"},
		})
	}
	vendors := map[string]any{}
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("bulk-vendor-%02d-%s", i, strings.Repeat("z", 32))
		mRes := pluginsdk.VendorManifestResult{
			ID:                  id,
			DisplayName:         "Bulk Vendor " + id,
			Version:             "1.0.0",
			WireProtocols:       []string{pluginsdk.WireOpenAIResponses},
			CompatibleHarnesses: []string{"codex_cli", "claude_code"},
			Models:              models,
			SupportsUsage:       false,
		}
		mJSON, _ := json.Marshal(map[string]any{"protocol": pluginsdk.VendorProtocolV1, "op": "manifest", "ok": true, "result": mRes})
		script := fmt.Sprintf("#!/bin/sh\nread -r req\ncase \"$req\" in\n  *'\"op\":\"manifest\"'*) cat <<'JSON'\n%s\nJSON\n  ;;\n  *) printf '{\"protocol\":\"curator-vendor-plugin/v1\",\"op\":\"probe\",\"ok\":true,\"result\":{\"available\":true,\"status\":\"ready\"}}\\n' ;;\nesac\n", string(mJSON))
		p, sum := writeExecutable(t, dir, fmt.Sprintf("bulk-%02d", i), script, 0o700)
		vendors[id] = map[string]any{"binary": p, "sha256": sum}
	}
	cfgRaw, _ := json.Marshal(map[string]any{"schema_version": 12, "plugins": map[string]any{"vendors": vendors}})
	if err := os.WriteFile(filepath.Join(home, "config.json"), cfgRaw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	reg, err := extplugin.LoadEffectiveRegistry(home, filepath.Join(dir, "absent-sys.json"))
	if err != nil {
		t.Fatalf("load big registry: %v", err)
	}
	rep := reg.BuildGuideReport(context.Background(), true, nil, 30000)
	if !rep.Truncated {
		t.Fatalf("expected >512 KiB guide report to set truncated=true (models=%d)", len(rep.Models))
	}
	if _, err := pluginsdk.EncodeBoundedJSON(&rep, extplugin.MaxGuideReportBytes); err != nil {
		t.Fatalf("truncated guide report still exceeds 512 KiB: %v", err)
	}

	// Dynamic built-in collision check (including all frozen runtime & agentic.Default declarations)
	for _, badID := range []string{"codex", "openai", "kimi-code", "claude", "qwen", "qwen-code", "pi-anthropic", "pi-openai", "pi-google", "pi-native"} {
		badHome := filepath.Join(dir, "bad-"+badID)
		_ = os.MkdirAll(badHome, 0o700)
		p, sum := writeExecutable(t, dir, "coll-"+badID, "#!/bin/sh\necho ok\n", 0o700)
		bRaw, _ := json.Marshal(map[string]any{"schema_version": 12, "plugins": map[string]any{"vendors": map[string]any{badID: map[string]any{"binary": p, "sha256": sum}}}})
		_ = os.WriteFile(filepath.Join(badHome, "config.json"), bRaw, 0o600)
		if _, err := extplugin.LoadEffectiveRegistry(badHome, filepath.Join(dir, "absent-sys.json")); err == nil {
			t.Fatalf("expected built-in collision for plugin id %q", badID)
		}
	}
}

func TestCanonicalDigestCrossLanguageGoldenAliasMergeAndLock(t *testing.T) {
	// Shared cross-language golden digest fixture matching Rust conf022 byte-for-byte (P0-1).
	const wantSHA = "d153703d1a5262e6bddc0e19a2a0776351f89c6573599062770e8a7aef3915d4"
	dir := makePrivateTempDir(t)
	home := filepath.Join(dir, "curator-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	sysPath := filepath.Join(dir, "sys-config.json")
	sysRaw := `{"schema_version":12,"plugins":{"vendors":{"sys-vendor":{"binary":"/opt/sys/v","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","allowed_harnesses":["codex","claude-code"],"allowed_auth_env":["Z_KEY","A_KEY"]}},"bindings":{"codex":{"default_vendor":"sys-vendor"}}},"locked":["plugins.bindings.codex"]}`
	userRaw := `{"schema_version":12,"skills_root":"skills","projects":{},"plugins":{"vendors":{"acme-proxy":{"binary":"/opt/plugins/acme","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","allowed_harnesses":["claude","codex_cli"],"allowed_auth_env":["ACME_KEY"]}},"bindings":{"codex_cli":{"default_vendor":"acme-proxy"},"claude-code":{"model_vendors":{"acme-claude":"acme-proxy"}}}}}`
	if err := os.WriteFile(sysPath, []byte(sysRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "config.json"), []byte(userRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	// LoadEffectiveRegistry enforces uid==0 on system files, so test CanonicalPluginsSHA256 directly on merged config
	// AND test user-layer alias canonicalization + duplicate-alias rejection via LoadEffectiveRegistry.
	merged := &extplugin.PluginsConfig{
		Vendors: map[string]extplugin.VendorPluginEntry{
			"sys-vendor": {
				Binary: "/opt/sys/v", SHA256: strings.Repeat("a", 64),
				AllowedHarnesses: []string{"codex", "claude-code"}, AllowedAuthEnv: []string{"Z_KEY", "A_KEY"},
			},
			"acme-proxy": {
				Binary: "/opt/plugins/acme", SHA256: strings.Repeat("b", 64),
				AllowedHarnesses: []string{"claude", "codex_cli"}, AllowedAuthEnv: []string{"ACME_KEY"},
			},
		},
		Bindings: map[string]extplugin.PluginBindingEntry{
			"codex":       {DefaultVendor: "sys-vendor"},
			"claude-code": {ModelVendors: map[string]string{"acme-claude": "acme-proxy"}},
		},
	}
	gotSHA, err := extplugin.CanonicalPluginsSHA256(merged)
	if err != nil {
		t.Fatalf("CanonicalPluginsSHA256: %v", err)
	}
	if gotSHA != wantSHA {
		t.Fatalf("cross-language digest mismatch: got %s, want %s", gotSHA, wantSHA)
	}
	// User-only file with alias binding key "codex" canonicalizes to "codex_cli"
	reg, err := extplugin.LoadEffectiveRegistry(home, filepath.Join(dir, "absent-sys.json"))
	if err != nil {
		t.Fatalf("LoadEffectiveRegistry: %v", err)
	}
	if _, ok := reg.Plugins.Bindings["claude_code"]; !ok {
		t.Fatalf("expected 'claude-code' binding normalized to 'claude_code', got %+v", reg.Plugins.Bindings)
	}
	// Duplicate aliased bindings ("codex" + "codex_cli") in same layer MUST fail closed
	dupHome := filepath.Join(dir, "dup-home")
	_ = os.MkdirAll(dupHome, 0o700)
	dupCfg := `{"schema_version":12,"plugins":{"bindings":{"codex":{"default_vendor":"openai"},"codex_cli":{"default_vendor":"openai"}}}}`
	_ = os.WriteFile(filepath.Join(dupHome, "config.json"), []byte(dupCfg), 0o600)
	if _, err := extplugin.LoadEffectiveRegistry(dupHome, filepath.Join(dir, "absent-sys.json")); err == nil {
		t.Fatalf("expected duplicate aliased binding keys codex/codex_cli to fail closed")
	}
}

func TestPermissionsInheritanceSpecParityExplicitBuiltInVendorAndFrames(t *testing.T) {
	dir := makePrivateTempDir(t)
	home := filepath.Join(dir, "curator-home")
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(binDir, 0o700)
	writeExecutable(t, binDir, "codex", "#!/bin/sh\necho codex 0.179.0\n", 0o700)
	writeExecutable(t, binDir, "claude", "#!/bin/sh\necho 2.1.274\n", 0o700)
	targetCLI, _ := writeExecutable(t, binDir, "example-cli-bin", "#!/bin/sh\necho ok\n", 0o700)
	vBin, vSum := writeExecutable(t, dir, "acme-vendor", vendorFixtureScript(), 0o700)
	hBin, hSum := writeExecutable(t, dir, "example-harness", harnessFixtureScript(targetCLI), 0o700)
	sentinel := filepath.Join(dir, "never-spawned.flag")
	overSentinel := filepath.Join(dir, "over-frame-spawned.flag")
	badProtoBin, badProtoSum := writeExecutable(t, dir, "bad-proto", fmt.Sprintf("#!/bin/sh\ntouch %q\nprintf '{\"protocol\":\"wrong/v1\",\"op\":\"manifest\",\"ok\":false,\"error\":{\"code\":\"plugin_exec_failed\",\"message\":\"nope\"}}\\n'\nexit 1\n", sentinel), 0o700)
	badOpBin, badOpSum := writeExecutable(t, dir, "bad-op", "#!/bin/sh\nprintf '{\"protocol\":\"curator-vendor-plugin/v1\",\"op\":\"probe\",\"ok\":false,\"error\":{\"code\":\"plugin_exec_failed\",\"message\":\"wrong op\"}}\\n'\nexit 1\n", 0o700)
	bothOKBin, bothOKSum := writeExecutable(t, dir, "both-ok", "#!/bin/sh\nprintf '{\"protocol\":\"curator-vendor-plugin/v1\",\"op\":\"manifest\",\"ok\":true,\"result\":{},\"error\":{\"code\":\"unknown_model\",\"message\":\"both\"}}\\n'\nexit 0\n", 0o700)
	bothErrBin, bothErrSum := writeExecutable(t, dir, "both-err", "#!/bin/sh\nprintf '{\"protocol\":\"curator-vendor-plugin/v1\",\"op\":\"manifest\",\"ok\":false,\"result\":{},\"error\":{\"code\":\"unknown_model\",\"message\":\"both\"}}\\n'\nexit 1\n", 0o700)
	emptyErrMsgBin, emptyErrMsgSum := writeExecutable(t, dir, "empty-err-msg", "#!/bin/sh\nprintf '{\"protocol\":\"curator-vendor-plugin/v1\",\"op\":\"manifest\",\"ok\":false,\"error\":{\"code\":\"unknown_model\",\"message\":\"\"}}\\n'\nexit 1\n", 0o700)
	bigErrMsgBin, bigErrMsgSum := writeExecutable(t, dir, "big-err-msg", fmt.Sprintf("#!/bin/sh\nprintf '{\"protocol\":\"curator-vendor-plugin/v1\",\"op\":\"manifest\",\"ok\":false,\"error\":{\"code\":\"unknown_model\",\"message\":\"%s\"}}\\n'\nexit 0\n", strings.Repeat("m", 513)), 0o700)
	wrongTargetQ2Bin, wrongTargetQ2Sum := writeExecutable(t, dir, "wrong-q2-target", `#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*) printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"wrong-q2","display_name":"W","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"auth_env_vars":["ACME_API_KEY"],"models":[{"id":"w-fast","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":false}}\n' ;;
  *'"op":"resolve_overlay"'*) printf '{"protocol":"curator-vendor-plugin/v1","op":"resolve_overlay","ok":true,"result":{"vendor_id":"wrong-q2","harness":"codex_cli","model":"w-fast","model_wire_id":"w-fast","wire_protocol":"openai_responses","endpoint":{"provider_id":"w","base_url":"http://127.0.0.1:18080/v1"},"credential_env_refs":{"ANTHROPIC_API_KEY":"ACME_API_KEY"}}}\n' ;;
esac
`, 0o700)
	overHarnessBin, overHarnessSum := writeExecutable(t, dir, "over-harness", fmt.Sprintf("#!/bin/sh\ntouch %q\necho '{}'\n", overSentinel), 0o700)

	cfg := map[string]any{
		"schema_version": 12,
		"plugins": map[string]any{
			"vendors": map[string]any{
				"acme-proxy":    map[string]any{"binary": vBin, "sha256": vSum, "allowed_auth_env": []string{"ACME_API_KEY"}},
				"bad-proto":     map[string]any{"binary": badProtoBin, "sha256": badProtoSum},
				"bad-op":        map[string]any{"binary": badOpBin, "sha256": badOpSum},
				"both-ok":       map[string]any{"binary": bothOKBin, "sha256": bothOKSum},
				"both-err":      map[string]any{"binary": bothErrBin, "sha256": bothErrSum},
				"empty-err-msg": map[string]any{"binary": emptyErrMsgBin, "sha256": emptyErrMsgSum},
				"big-err-msg":   map[string]any{"binary": bigErrMsgBin, "sha256": bigErrMsgSum},
				"wrong-q2":      map[string]any{"binary": wrongTargetQ2Bin, "sha256": wrongTargetQ2Sum, "allowed_auth_env": []string{"ACME_API_KEY"}},
			},
			"harnesses": map[string]any{
				"example-cli":  map[string]any{"binary": hBin, "sha256": hSum, "allowed_credential_targets": []string{"OPENAI_API_KEY"}},
				"over-harness": map[string]any{"binary": overHarnessBin, "sha256": overHarnessSum},
			},
			"bindings": map[string]any{
				"example-cli": map[string]any{"default_vendor": "openai"},
				"codex_cli":   map[string]any{"model_vendors": map[string]string{"gpt-6.3-astra": "anthropic", "gpt-6-9-test": "openai"}},
			},
		},
	}
	raw, _ := json.Marshal(cfg)
	_ = os.WriteFile(filepath.Join(home, "config.json"), raw, 0o600)
	reg, err := extplugin.LoadEffectiveRegistry(home, filepath.Join(dir, "absent-sys.json"))
	if err != nil {
		t.Fatalf("load registry: %v", err)
	}
	ctx := context.Background()
	baseEnv := []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + dir}

	// 1. P0-4 & P1-6 Authoritative effective permission inheritance AND banner agreement across Q1..Q4
	yoloPol := &agentic.PermissionsPolicy{Mode: agentic.PermissionModeYolo, Locked: false}
	for _, tc := range []struct {
		name string
		req  extplugin.CompileRequest
	}{
		{"Q1", extplugin.CompileRequest{Spec: &launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "s1", Harness: "codex_cli", Model: "gpt-6-luna", Effort: "high"}, ToolRelease: "0.179.0", Env: baseEnv, PermissionsPolicy: yoloPol}},
		{"Q2", extplugin.CompileRequest{Spec: &launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "s2", Harness: "codex_cli", Model: "acme-proxy/acme-fast"}, ToolRelease: "0.179.0", Env: baseEnv, PermissionsPolicy: yoloPol, AuthEnvPresent: map[string]bool{"ACME_API_KEY": true}}},
		{"Q3", extplugin.CompileRequest{Spec: &launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "s3", Harness: "example-cli", Model: "gpt-6-luna", Effort: "high"}, Env: baseEnv, PermissionsPolicy: yoloPol}},
		{"Q4", extplugin.CompileRequest{Spec: &launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "s4", Harness: "example-cli", Model: "acme-proxy/acme-fast"}, Env: baseEnv, PermissionsPolicy: yoloPol, AuthEnvPresent: map[string]bool{"ACME_API_KEY": true}}},
	} {
		res, err := reg.ResolveAndCompile(ctx, tc.req)
		if err != nil {
			t.Fatalf("%s inherited yolo failed: %v", tc.name, err)
		}
		if res.PermissionMode != "yolo" {
			t.Fatalf("%s expected inherited permission_mode=yolo, got %q", tc.name, res.PermissionMode)
		}
		if !strings.Contains(res.Banner, "perms=yolo") {
			t.Fatalf("%s expected banner perms=yolo to match resolved mode, got %q", tc.name, res.Banner)
		}
	}

	// 2. P1-3 & P1-4: 17-field LaunchSpec + 6-field RuntimeSnapshot golden parity & validation on external harness
	const golden17 = `{"version":"launch-spec/v1","seat":"ext-1","environment":"starter","harness":"example-cli","model":"acme-proxy/acme-fast","effort":"high","permissions":"native","cwd":"/tmp/ws","workspaces":["/tmp/ws"],"resume":"last","supervisor":"lead","backend":"native","tags":["t1"],"mode":"interactive","extra_args":["--flag","val"],"attachments":[{"slot":"board","required":true,"params":{"mode":"ro"}}],"interactive_delivery":"auto"}`
	const goldenSnap6 = `{"version":"seat-runtime/v1","seat":"ext-1","last_conversation_id":"conv-1","profile_rev":"rev1","started_at":"2026-12-27T00:00:00Z","exit_status":0}`
	var gs launchspec.LaunchSpec
	if err := json.Unmarshal([]byte(golden17), &gs); err != nil {
		t.Fatalf("unmarshal golden17: %v", err)
	}
	if err := gs.ValidateCommon(); err != nil {
		t.Fatalf("ValidateCommon golden17: %v", err)
	}
	if re, err := json.Marshal(gs); err != nil || string(re) != golden17 {
		t.Fatalf("17-field roundtrip mismatch:\ngot:  %s\nwant: %s", string(re), golden17)
	}
	var snap launchspec.RuntimeSnapshot
	if err := json.Unmarshal([]byte(goldenSnap6), &snap); err != nil {
		t.Fatalf("unmarshal goldenSnap6: %v", err)
	}
	if re, err := json.Marshal(snap); err != nil || string(re) != goldenSnap6 {
		t.Fatalf("6-field snapshot roundtrip mismatch:\ngot:  %s\nwant: %s", string(re), goldenSnap6)
	}
	for name, badSpec := range map[string]*launchspec.LaunchSpec{
		"bad_version": {Version: "launch-spec/v99", Seat: "ext-1", Harness: "example-cli"},
		"bad_ctrl":    {Version: launchspec.CurrentVersion, Seat: "ext-1", Harness: "example-cli", Model: "bad\nmodel"},
	} {
		if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{Spec: badSpec, Env: baseEnv}); !errors.Is(err, launchspec.ErrInvalidSpec) {
			t.Fatalf("%s: expected ErrInvalidSpec, got %v", name, err)
		}
	}

	// 3. P1-5 & P1-6: Conflicting built-in vendor binding fails closed; multi-vendor operator catalog.toml succeeds & malformed catalog propagates error!
	if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID: "codex_cli", Model: "gpt-6.3-astra", Env: baseEnv,
	}); err == nil {
		t.Fatalf("expected conflicting built-in vendor binding to fail closed")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrUnknownModel {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrUnknownModel, err)
	}
	catHome := filepath.Join(dir, "cat-home")
	_ = os.MkdirAll(filepath.Join(catHome, ".curator"), 0o700)
	multiCat := "schema_version = 1\n\n[vendors.openai.models.\"gpt-6-9-test\"]\ndescription = \"Operator openai test\"\nsystems = [\"codex\"]\neffort = { support = \"required\", accepts = [\"low\", \"high\"], recommended = \"low\" }\n\n[vendors.anthropic.models.\"claude-custom-test\"]\ndescription = \"Operator anthropic test\"\nsystems = [\"claude\"]\neffort = { support = \"required\", accepts = [\"low\", \"high\"], recommended = \"low\" }\n"
	if err := os.WriteFile(filepath.Join(catHome, ".curator", "catalog.toml"), []byte(multiCat), 0o600); err != nil {
		t.Fatalf("write multi-vendor catalog.toml: %v", err)
	}
	catEnv := []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + catHome}
	if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID: "codex_cli", Model: "gpt-6-9-test", Effort: "high", ToolRelease: "0.179.0", Env: catEnv,
	}); err != nil {
		t.Fatalf("expected Q1 explicit openai binding with multi-vendor catalog.toml to succeed, got %v", err)
	}
	// P1-4: Operator-declared Q1 catalog model stays on Q1 even when harness has a plugin default_vendor!
	defHome := filepath.Join(dir, "def-plugin-home")
	_ = os.MkdirAll(defHome, 0o700)
	defCfg, _ := json.Marshal(map[string]any{
		"schema_version": 12,
		"plugins": map[string]any{
			"vendors":  map[string]any{"acme-proxy": map[string]any{"binary": vBin, "sha256": vSum, "allowed_auth_env": []string{"ACME_API_KEY"}}},
			"bindings": map[string]any{"codex_cli": map[string]any{"default_vendor": "acme-proxy"}},
		},
	})
	_ = os.WriteFile(filepath.Join(defHome, "config.json"), defCfg, 0o600)
	defReg, err := extplugin.LoadEffectiveRegistry(defHome, filepath.Join(dir, "absent-sys.json"))
	if err != nil {
		t.Fatalf("load default-vendor reg: %v", err)
	}
	defRes, err := defReg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID: "codex_cli", Model: "gpt-6-9-test", Effort: "high", ToolRelease: "0.179.0", Env: catEnv,
	})
	if err != nil || len(defRes.CredentialBindings) != 0 {
		t.Fatalf("expected operator catalog Q1 model to stay on Q1 despite plugin default_vendor, got err=%v creds=%+v", err, defRes.CredentialBindings)
	}
	// P1-5: Q2 owning-harness target parity: codex_cli MUST reject ANTHROPIC_API_KEY in Go before launcher!
	if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID: "codex_cli", Model: "wrong-q2/w-fast", ToolRelease: "0.179.0", Env: baseEnv, AuthEnvPresent: map[string]bool{"ACME_API_KEY": true},
	}); err == nil {
		t.Fatalf("expected Q2 codex_cli with ANTHROPIC_API_KEY to fail closed in Go")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrUnauthorizedAuthEnv {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrUnauthorizedAuthEnv, err)
	}
	if err := os.WriteFile(filepath.Join(catHome, ".curator", "catalog.toml"), []byte("schema_version = 99\n"), 0o600); err != nil {
		t.Fatalf("write bad catalog.toml: %v", err)
	}
	if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID: "codex_cli", Model: "gpt-6-9-test", Effort: "high", ToolRelease: "0.179.0", Env: catEnv,
	}); err == nil {
		t.Fatalf("expected malformed catalog.toml error to propagate")
	} else if pe, ok := extplugin.AsPluginError(err); ok && pe.Code == pluginsdk.ErrUnknownModel {
		t.Fatalf("malformed catalog.toml must propagate catalog refusal, not fall through to unknown_model: %v", err)
	}

	// 4. P1-11 & P1-10: extra_args 32/33 + 2048/2049 + exact 262,144/262,145 framed request cap pre-dispatch!
	args32 := make([]string, 32)
	for i := range args32 {
		args32[i] = strings.Repeat("a", 2048)
	}
	if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID: "example-cli", Model: "gpt-6-luna", Effort: "high", NativeArgs: args32, Env: baseEnv,
	}); err != nil {
		t.Fatalf("expected 32x2048 extra_args to succeed, got %v", err)
	}
	if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID: "example-cli", Model: "gpt-6-luna", Effort: "high", NativeArgs: append(slices.Clone(args32), "x"), Env: baseEnv,
	}); err == nil {
		t.Fatalf("expected 33 extra_args to fail")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginRequestTooLarge {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginRequestTooLarge, err)
	}
	if _, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		EnvID: "example-cli", Model: "gpt-6-luna", Effort: "high", NativeArgs: []string{strings.Repeat("b", 2049)}, Env: baseEnv,
	}); err == nil {
		t.Fatalf("expected 2049-byte extra_arg to fail")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginRequestTooLarge {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginRequestTooLarge, err)
	}
	// Exact schema-valid 262,144-byte frame accepted vs 262,145-byte frame rejected pre-dispatch without spawning handler (P1-8)!
	// Uses <=32 env keys of <=4096 chars and 4 extra_args of 1500 chars (100% Ajv strict:true valid).
	basePlan := pluginsdk.PlanLaunchPayload{
		Harness: "example-cli", Mode: "interactive", Model: "gpt-6-luna", Effort: "high", Permissions: "native",
		Resume:           pluginsdk.ResumeSpec{Mode: "none"},
		ExtraArgs:        []string{strings.Repeat("a", 1500), strings.Repeat("a", 1500), strings.Repeat("a", 1500), strings.Repeat("a", 1500)},
		VendorDescriptor: pluginsdk.VendorDescriptor{VendorID: "openai", Origin: "builtin", WireProtocol: pluginsdk.WireOpenAIResponses, ModelWireID: "gpt-6-luna", Env: map[string]string{}},
	}
	for i := 0; i < 31; i++ {
		basePlan.VendorDescriptor.Env[fmt.Sprintf("PAD_%02d", i)] = strings.Repeat("\"", 4096)
	}
	basePlan.VendorDescriptor.Env["PAD_TAIL"] = ""
	probeFrame, err := pluginsdk.EncodeBoundedJSONLine(pluginsdk.RequestEnvelope{
		Protocol: pluginsdk.HarnessProtocolV1, Op: "plan_launch",
		Payload: func() json.RawMessage { b, _ := json.Marshal(basePlan); return b }(),
	}, pluginsdk.MaxRequestBytes*2)
	if err != nil {
		t.Fatalf("measure base frame: %v", err)
	}
	padNeed := pluginsdk.MaxRequestBytes - len(probeFrame)
	if padNeed < 0 || padNeed+1 > 4096 || len(basePlan.VendorDescriptor.Env) > 32 {
		t.Fatalf("schema-valid frame bounds violated: padNeed=%d keys=%d", padNeed, len(basePlan.VendorDescriptor.Env))
	}
	exactPlan := basePlan
	exactPlan.VendorDescriptor.Env = maps.Clone(basePlan.VendorDescriptor.Env)
	exactPlan.VendorDescriptor.Env["PAD_TAIL"] = strings.Repeat("p", padNeed)
	exactEncoded, err := pluginsdk.EncodeBoundedJSONLine(pluginsdk.RequestEnvelope{
		Protocol: pluginsdk.HarnessProtocolV1, Op: "plan_launch",
		Payload: func() json.RawMessage { b, _ := json.Marshal(exactPlan); return b }(),
	}, pluginsdk.MaxRequestBytes*2)
	if err != nil || len(exactEncoded) != pluginsdk.MaxRequestBytes {
		t.Fatalf("expected exact frame length %d, got %d err=%v", pluginsdk.MaxRequestBytes, len(exactEncoded), err)
	}
	if _, err := reg.CallHarnessPlanLaunch(ctx, "example-cli", exactPlan); err != nil {
		t.Fatalf("expected exact schema-valid 262,144-byte framed request to succeed, got %v", err)
	}
	overPlan := basePlan
	overPlan.Harness = "over-harness" // 1 byte longer than "example-cli" -> padNeed hits exact 262,145!
	overPlan.VendorDescriptor.Env = maps.Clone(basePlan.VendorDescriptor.Env)
	overPlan.VendorDescriptor.Env["PAD_TAIL"] = strings.Repeat("p", padNeed)
	overEncoded, err := pluginsdk.EncodeBoundedJSONLine(pluginsdk.RequestEnvelope{
		Protocol: pluginsdk.HarnessProtocolV1, Op: "plan_launch",
		Payload: func() json.RawMessage { b, _ := json.Marshal(overPlan); return b }(),
	}, pluginsdk.MaxRequestBytes*2)
	if err != nil || len(overEncoded) != pluginsdk.MaxRequestBytes+1 {
		t.Fatalf("expected over frame length %d, got %d err=%v", pluginsdk.MaxRequestBytes+1, len(overEncoded), err)
	}
	if _, err := reg.CallHarnessPlanLaunch(ctx, "over-harness", overPlan); err == nil {
		t.Fatalf("expected 262,145-byte framed request to fail pre-dispatch")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginRequestTooLarge {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginRequestTooLarge, err)
	}
	if _, err := os.Stat(overSentinel); !os.IsNotExist(err) {
		t.Fatalf("oversized 262,145-byte request must never spawn handler")
	}

	// 5. P1-7 & P1-9: Pre-cancelled context MUST fail before spawning AND VerifyAndStageBinaryContext cleans up!
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := reg.CallVendorManifest(canceledCtx, "bad-proto"); err == nil {
		t.Fatalf("expected pre-cancelled context to fail")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginTimeout {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginTimeout, err)
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("cancelled invocation must not spawn plugin")
	}
	stageHome := filepath.Join(dir, "stage-cancel-home")
	_ = os.MkdirAll(stageHome, 0o700)
	if _, err := extplugin.VerifyAndStageBinaryContext(canceledCtx, stageHome, vBin, vSum); err == nil {
		t.Fatalf("expected cancelled VerifyAndStageBinaryContext to fail")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginTimeout {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrPluginTimeout, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(stageHome, ".plugin-exec")); len(entries) != 0 {
		t.Fatalf("cancelled staging must leave zero staged files, found %d", len(entries))
	}

	// 6. P1-14 & P1-10: Wrong protocol/op yields plugin_protocol_mismatch; dual result+error rejected on exit 0 & 1!
	for _, id := range []string{"bad-proto", "bad-op"} {
		if _, err := reg.CallVendorManifest(ctx, id); err == nil {
			t.Fatalf("%s: expected protocol mismatch error", id)
		} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginProtocolMismatch {
			t.Fatalf("%s: expected %s, got %v", id, pluginsdk.ErrPluginProtocolMismatch, err)
		}
	}
	for _, id := range []string{"both-ok", "both-err", "empty-err-msg", "big-err-msg"} {
		if _, err := reg.CallVendorManifest(ctx, id); err == nil {
			t.Fatalf("%s: expected closed envelope violation rejection", id)
		} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginInvalidResponse {
			t.Fatalf("%s: expected %s, got %v", id, pluginsdk.ErrPluginInvalidResponse, err)
		}
	}
}

func TestGuideAggregateDeadlineCancellationAndZeroModel32MaxHarnessesBudget(t *testing.T) {
	dir := makePrivateTempDir(t)

	// Part A (P1-9): Aggregate deadline stops subsequent plugins from spawning!
	homeA := filepath.Join(dir, "home-a")
	_ = os.MkdirAll(homeA, 0o700)
	neverRan := filepath.Join(dir, "second-ran.flag")
	slowBin, slowSum := writeExecutable(t, dir, "a-slow", "#!/bin/sh\nsleep 2\n", 0o700)
	secondBin, secondSum := writeExecutable(t, dir, "z-second", fmt.Sprintf("#!/bin/sh\ntouch %q\necho '{}'\n", neverRan), 0o700)
	rawA, _ := json.Marshal(map[string]any{"schema_version": 12, "plugins": map[string]any{"vendors": map[string]any{
		"aa-slow":   map[string]any{"binary": slowBin, "sha256": slowSum, "timeout_seconds": 5},
		"zz-second": map[string]any{"binary": secondBin, "sha256": secondSum, "timeout_seconds": 5},
	}}})
	_ = os.WriteFile(filepath.Join(homeA, "config.json"), rawA, 0o600)
	regA, err := extplugin.LoadEffectiveRegistry(homeA, filepath.Join(dir, "absent-sys.json"))
	if err != nil {
		t.Fatal(err)
	}
	repA := regA.BuildGuideReport(context.Background(), true, nil, 150)
	if _, err := os.Stat(neverRan); !os.IsNotExist(err) {
		t.Fatalf("second plugin must not be spawned after aggregate probe deadline elapsed")
	}
	foundSecondTimeout := false
	for _, v := range repA.Vendors {
		if v.ID == "zz-second" && v.ErrorCode == pluginsdk.ErrPluginTimeout {
			foundSecondTimeout = true
		}
	}
	if !foundSecondTimeout {
		t.Fatalf("expected zz-second timeout row, got %+v", repA.Vendors)
	}

	// Part B (P1-17): 32 max-size harness rows (0 models, >533 KiB raw!) MUST truncate to <= 512 KiB framed!
	bigArgv := make([]string, 32)
	for i := range bigArgv {
		bigArgv[i] = strings.Repeat("a", 512)
	}
	repB := extplugin.RuntimeGuideReport{
		Protocol:      "runtime-provider/v1",
		Provider:      "curator-runtime",
		SchemaVersion: 1,
		Probed:        true,
		Harnesses:     make([]extplugin.GuideHarnessRow, 0, 32),
		Vendors:       []extplugin.GuideVendorRow{},
		Bindings:      []extplugin.GuideBindingRow{},
		Models:        []extplugin.GuideModelRow{},
	}
	for i := 0; i < 32; i++ {
		id := fmt.Sprintf("max-harness-%02d", i)
		repB.Harnesses = append(repB.Harnesses, extplugin.GuideHarnessRow{
			ID: id, Origin: "plugin", Status: pluginsdk.ProbeReady,
			DisplayName: "Max Harness " + id, Version: "1.0.0",
			WireProtocols:     []string{pluginsdk.WireOpenAIResponses},
			StructuredAdapter: &pluginsdk.StructuredAdapter{Protocol: pluginsdk.ACPProtocolV1, Argv: bigArgv, Capabilities: []string{"streaming"}},
		})
	}
	if _, err := pluginsdk.EncodeBoundedJSONLine(&repB, extplugin.MaxGuideReportBytes); err == nil {
		t.Fatalf("expected raw 32 max-size harness report to exceed 512 KiB before budgeting")
	}
	extplugin.EnforceGuideReportBudget(&repB)
	if !repB.Truncated {
		t.Fatalf("expected 32 max-size harness report to set truncated=true")
	}
	if framed, err := pluginsdk.EncodeBoundedJSONLine(&repB, extplugin.MaxGuideReportBytes); err != nil {
		t.Fatalf("expected framed 32-harness report <= 512 KiB, got %v", err)
	} else if len(framed) > extplugin.MaxGuideReportBytes {
		t.Fatalf("framed len %d > %d", len(framed), extplugin.MaxGuideReportBytes)
	}
}

func TestCallVendorUsageContractAndFIFOCustodyNonBlock(t *testing.T) {
	dir := makePrivateTempDir(t)
	curHome := filepath.Join(dir, "curator")
	_ = os.MkdirAll(curHome, 0o700)

	// 1. FIFO config file MUST fail immediately via O_NONBLOCK without hanging!
	fifoHome := filepath.Join(dir, "fifo-home")
	_ = os.MkdirAll(fifoHome, 0o700)
	fifoCfg := filepath.Join(fifoHome, "config.json")
	if err := syscall.Mkfifo(fifoCfg, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := extplugin.LoadEffectiveRegistry(fifoHome, filepath.Join(dir, "absent-sys.json")); err == nil {
		t.Fatalf("expected FIFO config.json rejected immediately")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginPathUntrusted {
		t.Fatalf("expected plugin_path_untrusted for FIFO config, got %v", err)
	}

	// 2. CallVendorUsage & CallVendorManifestForUsage:
	// - allow_usage_env=false passes ZERO secrets; allow_usage_env=true passes ONLY intersected allowed env;
	// - BROWSER=/usr/bin/false + NO_BROWSER=1 pinned on BOTH manifest and usage;
	// - pipe-free AND pipe-holding descendants are reaped on BOTH manifest and usage (non-skipping marker checks!).
	manifestPipeFreePID := filepath.Join(dir, "manifest-pf.pid")
	manifestPipeHoldPID := filepath.Join(dir, "manifest-ph.pid")
	usagePipeFreePID := filepath.Join(dir, "usage-pf.pid")
	usagePipeHoldPID := filepath.Join(dir, "usage-ph.pid")
	noSpawnMarker := filepath.Join(dir, "no-spawn")
	plugScript := fmt.Sprintf(`#!/bin/sh
read -r req
if [ "$BROWSER" != "/usr/bin/false" ] || [ "$NO_BROWSER" != "1" ]; then exit 41; fi
if [ -n "$UNRELATED_SECRET" ] || [ -n "$DENIED_PTR" ]; then exit 42; fi
case "$req" in
  *'"op":"manifest"'*)
    if [ -n "$GRANTED_KEY" ]; then exit 43; fi
    (sleep 30 </dev/null >/dev/null 2>&1) &
    echo $! > %q
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"usage-v","display_name":"UsageV","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"auth_env_vars":["GRANTED_KEY","DENIED_PTR"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    (sleep 30 </dev/null >/dev/null 2>&1) &
    echo $! > %q
    if [ -n "$GRANTED_KEY" ]; then
      printf '{"protocol":"curator-vendor-plugin/v1","op":"usage","ok":true,"result":{"supported":true,"summary":"with-env","remaining_fraction":0.8}}\n'
    else
      printf '{"protocol":"curator-vendor-plugin/v1","op":"usage","ok":true,"result":{"supported":true,"summary":"no-env","remaining_fraction":0.5}}\n'
    fi
    ;;
esac
`, manifestPipeFreePID, usagePipeFreePID)
	// Pipe-holding descendant script: spawns grandchild holding stdout/stderr open on BOTH manifest AND usage!
	pipeHoldScript := fmt.Sprintf(`#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    (sleep 30) &
    echo $! > %q
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"pipehold-v","display_name":"PipeHold","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    (sleep 30) &
    echo $! > %q
    printf '{"protocol":"curator-vendor-plugin/v1","op":"usage","ok":true,"result":{"supported":true,"summary":"ok"}}\n'
    ;;
esac
`, manifestPipeHoldPID, usagePipeHoldPID)
	// Failing usage plugin (exits 1 after receiving authorized secret) -> ForwardedSecrets MUST still be returned!
	failUsageScript := `#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"fail-env","display_name":"FailEnv","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"auth_env_vars":["GRANTED_KEY"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    exit 1
    ;;
esac
`
	pBin, pSum := writeExecutable(t, dir, "usage-v", plugScript, 0o700)
	pHold, sHold := writeExecutable(t, dir, "pipehold-v", pipeHoldScript, 0o700)
	pFail, sFail := writeExecutable(t, dir, "fail-env", failUsageScript, 0o700)
	pNoSup, sNoSup := writeExecutable(t, dir, "nosup-v", fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 99\n", noSpawnMarker), 0o700)

	fTrue := true
	fFalse := false
	rawCfg, _ := json.Marshal(map[string]any{
		"schema_version": 12,
		"plugins": map[string]any{
			"vendors": map[string]any{
				"usage-v":    map[string]any{"binary": pBin, "sha256": pSum, "allowed_auth_env": []string{"GRANTED_KEY", "DENIED_PTR"}, "allow_usage_env": fFalse},
				"usage-env":  map[string]any{"binary": pBin, "sha256": pSum, "allowed_auth_env": []string{"GRANTED_KEY", "DENIED_PTR"}, "allow_usage_env": fTrue},
				"fail-env":   map[string]any{"binary": pFail, "sha256": sFail, "allowed_auth_env": []string{"GRANTED_KEY"}, "allow_usage_env": fTrue},
				"pipehold-v": map[string]any{"binary": pHold, "sha256": sHold, "timeout_seconds": 10},
				"nosup-v":    map[string]any{"binary": pNoSup, "sha256": sNoSup},
			},
		},
	})
	_ = os.WriteFile(filepath.Join(curHome, "config.json"), rawCfg, 0o600)
	reg, err := extplugin.LoadEffectiveRegistry(curHome, filepath.Join(dir, "absent-sys.json"))
	if err != nil {
		t.Fatal(err)
	}

	assertPIDDead := func(label, path string) {
		t.Helper()
		rawPID, rerr := os.ReadFile(path)
		if rerr != nil {
			t.Fatalf("%s: expected grandchild PID marker %s to exist: %v", label, path, rerr)
		}
		var pid int
		if n, serr := fmt.Sscanf(strings.TrimSpace(string(rawPID)), "%d", &pid); serr != nil || n != 1 || pid <= 0 {
			t.Fatalf("%s: failed to parse grandchild PID from %q: %v", label, string(rawPID), serr)
		}
		dl := time.Now().Add(2 * time.Second)
		for time.Now().Before(dl) {
			if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("%s: grandchild pid %d survived unconditional -pgid cleanup", label, pid)
	}

	ctx := context.Background()
	baseEnv := []string{"PATH=/usr/bin:/bin", "HOME=" + dir}
	hostEnv := []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "GRANTED_KEY=SecretToken12345", "DENIED_PTR=BlockedVal", "UNRELATED_SECRET=LeakMeNot"}
	denied := map[string]bool{"DENIED_PTR": true}

	// supports_usage=false MUST fail ErrUsageUnsupported without spawning!
	if _, err := reg.CallVendorUsage(ctx, "nosup-v", &pluginsdk.VendorManifestResult{ID: "nosup-v", SupportsUsage: false}, extplugin.UsageInvocation{BaseEnv: baseEnv, HostEnv: hostEnv}); err == nil {
		t.Fatalf("expected ErrUsageUnsupported")
	} else if pe, ok := extplugin.AsPluginError(err); !ok || pe.Code != pluginsdk.ErrUsageUnsupported {
		t.Fatalf("expected %s, got %v", pluginsdk.ErrUsageUnsupported, err)
	}
	if _, err := os.Stat(noSpawnMarker); !os.IsNotExist(err) {
		t.Fatalf("supports_usage=false spawned plugin subprocess")
	}

	// Manifest for usage runs with explicit baseEnv + BROWSER=/usr/bin/false and zero GRANTED_KEY,
	// AND kills pipe-free descendant on completion!
	man, err := reg.CallVendorManifestForUsage(ctx, "usage-v", baseEnv)
	if err != nil || !man.SupportsUsage {
		t.Fatalf("CallVendorManifestForUsage: %v (%+v)", err, man)
	}
	assertPIDDead("manifest_pipe_free", manifestPipeFreePID)

	// allow_usage_env=false -> zero secrets forwarded AND pipe-free descendant killed!
	resNoEnv, err := reg.CallVendorUsage(ctx, "usage-v", &man, extplugin.UsageInvocation{BaseEnv: baseEnv, HostEnv: hostEnv, DeniedEnvKeys: denied})
	if err != nil || resNoEnv.Result.Summary != "no-env" || len(resNoEnv.ForwardedSecrets) != 0 {
		t.Fatalf("allow_usage_env=false unexpected: err=%v res=%+v", err, resNoEnv)
	}
	assertPIDDead("usage_pipe_free", usagePipeFreePID)

	// Pipe-holding descendants holding stdout/stderr open are reaped cleanly on BOTH manifest AND usage!
	manHold, err := reg.CallVendorManifestForUsage(ctx, "pipehold-v", baseEnv)
	if err != nil {
		t.Fatalf("pipehold manifest: %v", err)
	}
	assertPIDDead("manifest_pipe_holding", manifestPipeHoldPID)
	resHold, err := reg.CallVendorUsage(ctx, "pipehold-v", &manHold, extplugin.UsageInvocation{BaseEnv: baseEnv, HostEnv: hostEnv})
	if err != nil || resHold.Result.Summary != "ok" {
		t.Fatalf("pipehold usage unexpected: err=%v res=%+v", err, resHold)
	}
	assertPIDDead("usage_pipe_holding", usagePipeHoldPID)

	// Post-start failed usage call MUST preserve ForwardedSecrets for downstream report-wide privacy audit!
	manFail, err := reg.CallVendorManifestForUsage(ctx, "fail-env", baseEnv)
	if err != nil {
		t.Fatalf("fail-env manifest: %v", err)
	}
	resFail, err := reg.CallVendorUsage(ctx, "fail-env", &manFail, extplugin.UsageInvocation{BaseEnv: baseEnv, HostEnv: hostEnv})
	if err == nil || len(resFail.ForwardedSecrets) != 1 || resFail.ForwardedSecrets[0] != "SecretToken12345" {
		t.Fatalf("post-start failed usage call must return error AND preserve ForwardedSecrets, got err=%v res=%+v", err, resFail)
	}

	// Pre-start cancelled usage call MUST NOT report ForwardedSecrets (process never started!).
	preCancelCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	resPreFail, err := reg.CallVendorUsage(preCancelCtx, "fail-env", &manFail, extplugin.UsageInvocation{BaseEnv: baseEnv, HostEnv: hostEnv})
	if err == nil || len(resPreFail.ForwardedSecrets) != 0 {
		t.Fatalf("pre-start cancelled usage call must return error with 0 ForwardedSecrets, got err=%v res=%+v", err, resPreFail)
	}

	// allow_usage_env=true -> ONLY GRANTED_KEY forwarded (DENIED_PTR excluded), ForwardedSecrets recorded!
	manEnv := man
	manEnv.ID = "usage-env"
	resWithEnv, err := reg.CallVendorUsage(ctx, "usage-env", &manEnv, extplugin.UsageInvocation{BaseEnv: baseEnv, HostEnv: hostEnv, DeniedEnvKeys: denied})
	if err != nil || resWithEnv.Result.Summary != "with-env" || len(resWithEnv.ForwardedSecrets) != 1 || resWithEnv.ForwardedSecrets[0] != "SecretToken12345" {
		t.Fatalf("allow_usage_env=true unexpected: err=%v res=%+v", err, resWithEnv)
	}
}
