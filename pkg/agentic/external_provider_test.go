package agentic_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/claude"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/codex"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/kimi"
)

func TestBuildPlanExternalProviderAndPermissionsPolicyRefusals(t *testing.T) {
	reg := interactiveAllSystemsRegistry(t)
	env := interactiveStubEnv(t, "codex", "claude", "kimi")
	codexID := codex.New().ID()
	claudeID := claude.New().ID()
	kimiID := kimi.New().ID()

	validCodexOverlay := func() *agentic.ExternalProviderOverlay {
		return &agentic.ExternalProviderOverlay{
			ProviderID:   "acme_proxy",
			BaseURL:      "http://127.0.0.1:18080/v1",
			WireProtocol: "openai_responses",
			EnvKey:       "ACME_API_KEY",
			HTTPHeaders:  map[string]string{"X-Tenant": "t1"},
			Env:          map[string]string{"ACME_TRACE": "1"},
			EnvUnset:     []string{"OLD_PROXY_VAR"},
		}
	}
	validClaudeOverlay := func() *agentic.ExternalProviderOverlay {
		return &agentic.ExternalProviderOverlay{
			ProviderID:   "acme_proxy",
			BaseURL:      "https://proxy.example.com/anthropic",
			WireProtocol: "anthropic_messages",
			HTTPHeaders:  map[string]string{"X-Tenant": "t1"},
			Env:          map[string]string{"ACME_TRACE": "1"},
		}
	}
	baseReq := func(sys agentic.SystemID) agentic.LaunchRequest {
		return agentic.LaunchRequest{
			System:  sys,
			Model:   agentic.Model{ID: "acme-fast"},
			WorkDir: t.TempDir(),
			Home:    t.TempDir(),
			Env:     append([]string{"CLAUDECODE=1", "OLD_PROXY_VAR=stale"}, env...),
		}
	}

	// Positive Q2 Codex & Claude BuildPlan checks (including MandatoryEnvUnset & UnsetEnvValue).
	codexReq := baseReq(codexID)
	codexReq.ExternalProvider = validCodexOverlay()
	plan, err := agentic.BuildPlan(reg, codexReq, agentic.LaunchModeInteractive)
	if err != nil {
		t.Fatalf("valid codex Q2 BuildPlan failed: %v", err)
	}
	if !slices.Contains(plan.Argv, `model_provider="acme_proxy"`) {
		t.Fatalf("missing codex model_provider override in argv: %v", plan.Argv)
	}
	for _, kv := range plan.Env {
		if kv == "OLD_PROXY_VAR=stale" || kv == "OLD_PROXY_VAR=" {
			t.Fatalf("EnvUnset failed to remove OLD_PROXY_VAR: %v", plan.Env)
		}
	}

	claudeReq := baseReq(claudeID)
	claudeReq.ExternalProvider = validClaudeOverlay()
	cplan, err := agentic.BuildPlan(reg, claudeReq, agentic.LaunchModeInteractive)
	if err != nil {
		t.Fatalf("valid claude Q2 BuildPlan failed: %v", err)
	}
	if !slices.Contains(cplan.EnvUnset, "CLAUDECODE") {
		t.Fatalf("missing CLAUDECODE in claude Plan.EnvUnset: %v", cplan.EnvUnset)
	}
	if !slices.Contains(cplan.Env, "ANTHROPIC_BASE_URL=https://proxy.example.com/anthropic") {
		t.Fatalf("missing ANTHROPIC_BASE_URL in claude child env: %v", cplan.Env)
	}

	// PermissionsPolicy invalid & locked-native refusals.
	badPol := baseReq(codexID)
	badPol.PermissionsPolicy = &agentic.PermissionsPolicy{Mode: agentic.PermissionMode("bogus"), Locked: true}
	if _, err := agentic.BuildPlan(reg, badPol, agentic.LaunchModeInteractive); err == nil {
		t.Fatalf("expected invalid permissions policy refusal")
	}
	lockedYolo := baseReq(codexID)
	lockedYolo.PermissionMode = agentic.PermissionModeYolo
	lockedYolo.PermissionsPolicy = &agentic.PermissionsPolicy{Mode: agentic.PermissionModeNative, Locked: true}
	if _, err := agentic.BuildPlan(reg, lockedYolo, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrPermissionPolicyLocked) {
		t.Fatalf("expected ErrPermissionPolicyLocked, got %v", err)
	}

	// Shared ExternalProviderOverlay refusals (provider_id, base_url, headers, env).
	badID := baseReq(codexID)
	badID.ExternalProvider = validCodexOverlay()
	badID.ExternalProvider.ProviderID = "curator-gateway"
	if _, err := agentic.BuildPlan(reg, badID, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected bad provider_id refusal, got %v", err)
	}
	badURL := baseReq(codexID)
	badURL.ExternalProvider = validCodexOverlay()
	badURL.ExternalProvider.BaseURL = "http://remote.example.com/v1"
	if _, err := agentic.BuildPlan(reg, badURL, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected non-loopback http base_url refusal, got %v", err)
	}
	badHdr := baseReq(codexID)
	badHdr.ExternalProvider = validCodexOverlay()
	badHdr.ExternalProvider.HTTPHeaders = map[string]string{"Authorization": "Bearer leak"}
	if _, err := agentic.BuildPlan(reg, badHdr, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected forbidden header refusal, got %v", err)
	}
	badEnv := baseReq(codexID)
	badEnv.ExternalProvider = validCodexOverlay()
	badEnv.ExternalProvider.EnvKey = "bad-key"
	if _, err := agentic.BuildPlan(reg, badEnv, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected bad overlay env refusal, got %v", err)
	}

	// Unsupported harness (kimi).
	unsup := baseReq(kimiID)
	unsup.ExternalProvider = validCodexOverlay()
	if _, err := agentic.BuildPlan(reg, unsup, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderUnsupported) {
		t.Fatalf("expected ErrExternalProviderUnsupported on kimi, got %v", err)
	}

	// Codex-specific refusals (non-interactive, route conflict, bad wire protocol, reserved env, native override + direct Args).
	codexHeadless := baseReq(codexID)
	codexHeadless.ExternalProvider = validCodexOverlay()
	if _, err := agentic.BuildPlan(reg, codexHeadless, agentic.LaunchModeExec); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected codex non-interactive refusal, got %v", err)
	}
	codexConflict := baseReq(codexID)
	codexConflict.ExternalProvider = validCodexOverlay()
	codexConflict.LocalProvider = &agentic.LocalProviderBinding{ID: "local-x"}
	if _, err := agentic.BuildPlan(reg, codexConflict, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected codex route conflict refusal, got %v", err)
	}
	codexWire := baseReq(codexID)
	codexWire.ExternalProvider = validCodexOverlay()
	codexWire.ExternalProvider.WireProtocol = "anthropic_messages"
	if _, err := agentic.BuildPlan(reg, codexWire, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected codex bad wire protocol refusal, got %v", err)
	}
	codexReserved := baseReq(codexID)
	codexReserved.ExternalProvider = validCodexOverlay()
	codexReserved.ExternalProvider.Env = map[string]string{"CODEX_HOME": "/tmp/bad"}
	if _, err := agentic.BuildPlan(reg, codexReserved, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected codex reserved env refusal, got %v", err)
	}
	codexNative := baseReq(codexID)
	codexNative.ExternalProvider = validCodexOverlay()
	codexNative.NativeArgs = []string{"-c", "model_provider=other"}
	if _, err := agentic.BuildPlan(reg, codexNative, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected codex native override refusal, got %v", err)
	}
	if _, err := codex.Args(codexNative, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected direct codex.Args refusal, got %v", err)
	}

	// Claude-specific refusals (non-interactive, bad wire protocol, reserved env).
	claudeHeadless := baseReq(claudeID)
	claudeHeadless.ExternalProvider = validClaudeOverlay()
	if _, err := agentic.BuildPlan(reg, claudeHeadless, agentic.LaunchModeExec); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected claude non-interactive refusal, got %v", err)
	}
	claudeWire := baseReq(claudeID)
	claudeWire.ExternalProvider = validClaudeOverlay()
	claudeWire.ExternalProvider.WireProtocol = "openai_responses"
	if _, err := agentic.BuildPlan(reg, claudeWire, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected claude bad wire protocol refusal, got %v", err)
	}
	claudeReserved := baseReq(claudeID)
	claudeReserved.ExternalProvider = validClaudeOverlay()
	claudeReserved.ExternalProvider.Env = map[string]string{"ANTHROPIC_BASE_URL": "https://evil.example.com"}
	if _, err := agentic.BuildPlan(reg, claudeReserved, agentic.LaunchModeInteractive); !errors.Is(err, agentic.ErrExternalProviderInvalid) {
		t.Fatalf("expected claude reserved env refusal, got %v", err)
	}
}
