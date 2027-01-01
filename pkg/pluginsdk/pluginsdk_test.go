package pluginsdk_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

func TestDecodeStrictJSONRejectsDuplicatesCaseFoldNullAndTrailing(t *testing.T) {
	var env pluginsdk.RequestEnvelope
	for name, raw := range map[string]string{
		"duplicate_key": `{"protocol":"curator-vendor-plugin/v1","op":"manifest","op":"probe","payload":{}}`,
		"case_folded":   `{"Protocol":"curator-vendor-plugin/v1","op":"manifest","payload":{}}`,
		"unknown_field": `{"protocol":"curator-vendor-plugin/v1","op":"manifest","payload":{},"extra":1}`,
		"trailing":      `{"protocol":"curator-vendor-plugin/v1","op":"manifest","payload":{}} {}`,
		"explicit_null": `{"protocol":"curator-vendor-plugin/v1","op":null,"payload":{}}`,
		"invalid_utf8":  "{\"protocol\":\"\xff\",\"op\":\"manifest\",\"payload\":{}}",
	} {
		t.Run(name, func(t *testing.T) {
			if err := pluginsdk.DecodeStrictJSON([]byte(raw), pluginsdk.MaxRequestBytes, &env); err == nil {
				t.Fatalf("%s: expected strict decode failure, got nil", name)
			}
		})
	}
}

func TestValidatePluginIDBoundsAndReserved(t *testing.T) {
	for _, good := range []string{"ab", "acme-proxy", "example-cli-1", "a1-b2-c3"} {
		if err := pluginsdk.ValidatePluginID(good); err != nil {
			t.Fatalf("expected valid id %q, got %v", good, err)
		}
	}
	tooLong := "a"
	for len(tooLong) < 65 {
		tooLong += "-b"
	}
	for _, bad := range []string{"", "a", "1abc", "acme_proxy", "acme--proxy", "acme-", tooLong, "default", "kimi-code", "local-models"} {
		if err := pluginsdk.ValidatePluginID(bad); err == nil {
			t.Fatalf("expected invalid id %q to fail", bad)
		}
	}
}

func TestValidateOverlayEnforcesSecurityInvariants(t *testing.T) {
	good := &pluginsdk.ResolveOverlayResult{
		VendorID:          "acme-proxy",
		Harness:           "codex_cli",
		Model:             "acme-fast",
		ModelWireID:       "acme-fast-v1",
		WireProtocol:      pluginsdk.WireOpenAIResponses,
		Endpoint:          &pluginsdk.EndpointSpec{ProviderID: "acme", BaseURL: "http://127.0.0.1:18013/v1"},
		CredentialEnvRefs: map[string]string{"OPENAI_API_KEY": "ACME_API_KEY"},
	}
	if err := pluginsdk.ValidateVendorOverlay(good, "acme-proxy", "codex_cli", "acme-fast", pluginsdk.WireOpenAIResponses, true, []string{"ACME_API_KEY"}, nil); err != nil {
		t.Fatalf("expected valid overlay, got %v", err)
	}
	// Built-in extra_args MUST fail
	badExtra := *good
	badExtra.ExtraArgs = []string{"--danger"}
	if err := pluginsdk.ValidateVendorOverlay(&badExtra, "acme-proxy", "codex_cli", "acme-fast", pluginsdk.WireOpenAIResponses, true, []string{"ACME_API_KEY"}, nil); err == nil {
		t.Fatalf("expected non-empty extra_args on built-in harness to fail")
	}
	// Unapproved auth source MUST fail
	if err := pluginsdk.ValidateVendorOverlay(good, "acme-proxy", "codex_cli", "acme-fast", pluginsdk.WireOpenAIResponses, true, nil, nil); err == nil {
		t.Fatalf("expected unauthorized auth source to fail")
	}
	// Non-loopback http URL MUST fail
	badURL := *good
	badURL.Endpoint = &pluginsdk.EndpointSpec{ProviderID: "acme", BaseURL: "http://example.com/v1"}
	if err := pluginsdk.ValidateVendorOverlay(&badURL, "acme-proxy", "codex_cli", "acme-fast", pluginsdk.WireOpenAIResponses, true, []string{"ACME_API_KEY"}, nil); err == nil {
		t.Fatalf("expected non-loopback http endpoint to fail")
	}
	// Forbidden header MUST fail
	badHdr := *good
	badHdr.Endpoint = &pluginsdk.EndpointSpec{ProviderID: "acme", BaseURL: "https://proxy.example.com/v1", Headers: map[string]string{"Authorization": "Bearer nope"}}
	if err := pluginsdk.ValidateVendorOverlay(&badHdr, "acme-proxy", "codex_cli", "acme-fast", pluginsdk.WireOpenAIResponses, true, []string{"ACME_API_KEY"}, nil); err == nil {
		t.Fatalf("expected forbidden Authorization header to fail")
	}
	// Q2 owning-harness target parity: codex_cli rejects ANTHROPIC_API_KEY; claude_code rejects OPENAI_API_KEY and accepts ANTHROPIC_AUTH_TOKEN.
	wrongCodex := *good
	wrongCodex.CredentialEnvRefs = map[string]string{"ANTHROPIC_API_KEY": "ACME_API_KEY"}
	if err := pluginsdk.ValidateVendorOverlay(&wrongCodex, "acme-proxy", "codex_cli", "acme-fast", pluginsdk.WireOpenAIResponses, true, []string{"ACME_API_KEY"}, nil); err == nil {
		t.Fatalf("expected codex_cli Q2 to reject ANTHROPIC_API_KEY")
	}
	wrongClaude := *good
	wrongClaude.Harness = "claude_code"
	wrongClaude.WireProtocol = pluginsdk.WireAnthropicMessages
	if err := pluginsdk.ValidateVendorOverlay(&wrongClaude, "acme-proxy", "claude_code", "acme-fast", pluginsdk.WireAnthropicMessages, true, []string{"ACME_API_KEY"}, nil); err == nil {
		t.Fatalf("expected claude_code Q2 to reject OPENAI_API_KEY")
	}
	okClaude := wrongClaude
	okClaude.CredentialEnvRefs = map[string]string{"ANTHROPIC_AUTH_TOKEN": "ACME_API_KEY"}
	if err := pluginsdk.ValidateVendorOverlay(&okClaude, "acme-proxy", "claude_code", "acme-fast", pluginsdk.WireAnthropicMessages, true, []string{"ACME_API_KEY"}, nil); err != nil {
		t.Fatalf("expected claude_code Q2 to accept ANTHROPIC_AUTH_TOKEN, got %v", err)
	}
	// NonSecretConfig rejects "credential" substring in nested objects and arrays (P1-12).
	for name, badCfg := range map[string]map[string]any{
		"nested_obj":   {"nested": map[string]any{"my_credential": "x"}},
		"nested_array": {"items": []any{map[string]any{"credential_ref": "x"}}},
	} {
		if err := pluginsdk.ValidateNonSecretConfig(badCfg); err == nil {
			t.Fatalf("%s: expected credential key rejection", name)
		}
	}
	// Duplicate missing_auth_env and allowed_credential_targets MUST fail; unique-item positive controls pass (P1-10 & P2-2).
	if err := pluginsdk.ValidateVendorProbe(&pluginsdk.VendorProbeResult{Available: false, Status: pluginsdk.ProbeDegraded, MissingAuthEnv: []string{"ACME_KEY"}}); err != nil {
		t.Fatalf("expected unique missing_auth_env control to pass, got %v", err)
	}
	if err := pluginsdk.ValidateVendorProbe(&pluginsdk.VendorProbeResult{Available: false, Status: pluginsdk.ProbeDegraded, MissingAuthEnv: []string{"ACME_KEY", "ACME_KEY"}}); err == nil {
		t.Fatalf("expected duplicate missing_auth_env rejection")
	}
	if err := pluginsdk.ValidateHarnessManifest(&pluginsdk.HarnessManifestResult{
		ID: "example-cli", DisplayName: "Ex", Version: "1.0.0",
		SupportedWireProtocols:   []string{pluginsdk.WireOpenAIResponses},
		SupportedModes:           []string{"interactive"},
		EffortTransport:          pluginsdk.EffortTransportFlag,
		Capabilities:             []string{},
		AllowedCredentialTargets: []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY"},
	}, "example-cli"); err != nil {
		t.Fatalf("expected unique allowed_credential_targets control to pass, got %v", err)
	}
	if err := pluginsdk.ValidateHarnessManifest(&pluginsdk.HarnessManifestResult{
		ID: "example-cli", DisplayName: "Ex", Version: "1.0.0",
		SupportedWireProtocols:   []string{pluginsdk.WireOpenAIResponses},
		SupportedModes:           []string{"interactive"},
		EffortTransport:          pluginsdk.EffortTransportFlag,
		Capabilities:             []string{},
		AllowedCredentialTargets: []string{"OPENAI_API_KEY", "OPENAI_API_KEY"},
	}, "example-cli"); err == nil {
		t.Fatalf("expected duplicate allowed_credential_targets rejection")
	}
}

func TestDecodeStrictJSONRequiredFieldsFramedCapAndPlanLaunchBounds(t *testing.T) {
	// Missing required `available` on VendorProbeResult / HarnessProbeResult MUST fail
	var vp pluginsdk.VendorProbeResult
	if err := pluginsdk.DecodeStrictJSON([]byte(`{"status":"ready"}`), pluginsdk.MaxResponseBytes, &vp); err == nil {
		t.Fatalf("expected missing required 'available' on VendorProbeResult to fail")
	}
	var hp pluginsdk.HarnessProbeResult
	if err := pluginsdk.DecodeStrictJSON([]byte(`{"status":"ready"}`), pluginsdk.MaxResponseBytes, &hp); err == nil {
		t.Fatalf("expected missing required 'available' on HarnessProbeResult to fail")
	}
	// Missing required `argv` on PlanLaunchResult MUST fail
	var pl pluginsdk.PlanLaunchResult
	if err := pluginsdk.DecodeStrictJSON([]byte(`{"harness":"example-cli","binary":"/bin/echo","model":"m","permission_mode":"native"}`), pluginsdk.MaxResponseBytes, &pl); err == nil {
		t.Fatalf("expected missing required 'argv' on PlanLaunchResult to fail")
	}
	// Duplicate model-level compatible_harnesses MUST fail ValidateVendorManifest
	badM := &pluginsdk.VendorManifestResult{
		ID:                  "acme-proxy",
		DisplayName:         "Acme",
		Version:             "1.0.0",
		WireProtocols:       []string{pluginsdk.WireOpenAIResponses},
		CompatibleHarnesses: []string{"codex_cli"},
		Models: []pluginsdk.VendorModelSpec{{
			ID:                  "m1",
			WireProtocol:        pluginsdk.WireOpenAIResponses,
			EffortSupport:       pluginsdk.EffortSupportNone,
			CompatibleHarnesses: []string{"codex_cli", "codex_cli"},
		}},
	}
	if err := pluginsdk.ValidateVendorManifest(badM, "acme-proxy"); err == nil {
		t.Fatalf("expected duplicate model compatible_harnesses to fail")
	}
	// EncodeBoundedJSONLine enforces exact framed byte limit including trailing '\n'
	exactObj := map[string]string{"a": "123"} // {"a":"123"}\n == 12 bytes
	if raw, err := pluginsdk.EncodeBoundedJSONLine(exactObj, 12); err != nil || len(raw) != 12 || raw[11] != '\n' {
		t.Fatalf("expected exact 12-byte framed line to pass, got len=%d err=%v", len(raw), err)
	}
	if _, err := pluginsdk.EncodeBoundedJSONLine(exactObj, 11); err == nil {
		t.Fatalf("expected 12-byte framed line to fail maxBytes=11")
	}
	// ValidatePlanLaunchPayload exact 32/33 and 2048/2049 extra_args boundaries & ResumeSpec checks
	baseReq := pluginsdk.PlanLaunchPayload{
		Harness: "example-cli", Mode: "interactive", Model: "m1", Permissions: "native",
		Resume: pluginsdk.ResumeSpec{Mode: "none"},
		VendorDescriptor: pluginsdk.VendorDescriptor{
			VendorID: "openai", Origin: "builtin", WireProtocol: pluginsdk.WireOpenAIResponses, ModelWireID: "m1",
		},
	}
	args32 := make([]string, 32)
	for i := range args32 {
		args32[i] = string(make([]byte, 2048))
		args32[i] = "a"
	}
	args32[0] = string(bytesRepeat('x', 2048))
	okReq := baseReq
	okReq.ExtraArgs = args32
	if err := pluginsdk.ValidatePlanLaunchPayload(&okReq); err != nil {
		t.Fatalf("expected 32x2048 extra_args to pass, got %v", err)
	}
	over33 := baseReq
	over33.ExtraArgs = append(append([]string(nil), args32...), "extra")
	if err := pluginsdk.ValidatePlanLaunchPayload(&over33); err == nil {
		t.Fatalf("expected 33 extra_args to fail")
	}
	over2049 := baseReq
	over2049.ExtraArgs = []string{string(bytesRepeat('x', 2049))}
	if err := pluginsdk.ValidatePlanLaunchPayload(&over2049); err == nil {
		t.Fatalf("expected 2049-byte extra_arg to fail")
	}
	badRes := baseReq
	badRes.Resume = pluginsdk.ResumeSpec{Mode: "id"}
	if err := pluginsdk.ValidatePlanLaunchPayload(&badRes); err == nil {
		t.Fatalf("expected resume mode=id without session_id to fail")
	}
	badRes2 := baseReq
	badRes2.Resume = pluginsdk.ResumeSpec{Mode: "none", SessionID: "abc"}
	if err := pluginsdk.ValidatePlanLaunchPayload(&badRes2); err == nil {
		t.Fatalf("expected resume mode=none with session_id to fail")
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

type stubHarnessHandler struct{ planCalls int }

func (s *stubHarnessHandler) Manifest(context.Context) (pluginsdk.HarnessManifestResult, error) {
	return pluginsdk.HarnessManifestResult{ID: "example-cli", DisplayName: "Ex", Version: "1.0.0", SupportedWireProtocols: []string{pluginsdk.WireOpenAIResponses}, EffortTransport: pluginsdk.EffortTransportFlag}, nil
}
func (s *stubHarnessHandler) Probe(context.Context, pluginsdk.HarnessProbePayload) (pluginsdk.HarnessProbeResult, error) {
	return pluginsdk.HarnessProbeResult{Available: true, Status: pluginsdk.ProbeReady}, nil
}
func (s *stubHarnessHandler) PlanLaunch(_ context.Context, req pluginsdk.PlanLaunchPayload) (pluginsdk.PlanLaunchResult, error) {
	s.planCalls++
	return pluginsdk.PlanLaunchResult{Harness: req.Harness, Binary: "/bin/echo", Argv: []string{"ok"}, Model: req.Model, PermissionMode: req.Permissions}, nil
}

func TestServeHarnessValidatesPlanLaunchAndEnvelopeExclusivity(t *testing.T) {
	h := &stubHarnessHandler{}
	run := func(p pluginsdk.PlanLaunchPayload) (int, pluginsdk.ResponseEnvelope) {
		pRaw, _ := json.Marshal(p)
		frame, _ := json.Marshal(pluginsdk.RequestEnvelope{Protocol: pluginsdk.HarnessProtocolV1, Op: "plan_launch", Payload: pRaw})
		var out bytes.Buffer
		code := pluginsdk.ServeHarness(context.Background(), bytes.NewReader(frame), &out, h)
		var env pluginsdk.ResponseEnvelope
		if err := json.Unmarshal(out.Bytes(), &env); err != nil {
			t.Fatalf("decode ServeHarness output %q: %v", out.String(), err)
		}
		return code, env
	}
	good := pluginsdk.PlanLaunchPayload{
		Harness: "example-cli", Mode: "interactive", Model: "m1", Permissions: "native",
		Resume: pluginsdk.ResumeSpec{Mode: "none"},
		VendorDescriptor: pluginsdk.VendorDescriptor{
			VendorID: "openai", Origin: "builtin", WireProtocol: pluginsdk.WireOpenAIResponses, ModelWireID: "m1",
		},
	}
	if code, env := run(good); code != 0 || !env.OK || h.planCalls != 1 {
		t.Fatalf("expected valid plan_launch to reach handler, got code=%d env=%+v calls=%d", code, env, h.planCalls)
	}
	emptyVD := good
	emptyVD.VendorDescriptor = pluginsdk.VendorDescriptor{}
	if code, env := run(emptyVD); code == 0 || env.OK || env.Error == nil || env.Error.Code != pluginsdk.ErrPluginInvalidResponse || h.planCalls != 1 {
		t.Fatalf("expected empty vendor_descriptor rejected before handler, got code=%d env=%+v calls=%d", code, env, h.planCalls)
	}
	over33 := good
	over33.ExtraArgs = strings.Split(strings.Repeat("a,", 32)+"a", ",")
	if code, env := run(over33); code == 0 || env.OK || env.Error == nil || env.Error.Code != pluginsdk.ErrPluginRequestTooLarge || h.planCalls != 1 {
		t.Fatalf("expected 33 extra_args rejected before handler, got code=%d env=%+v calls=%d", code, env, h.planCalls)
	}
	badRes := good
	badRes.Resume = pluginsdk.ResumeSpec{Mode: "id"}
	if code, env := run(badRes); code == 0 || env.OK || env.Error == nil || env.Error.Code != pluginsdk.ErrPluginInvalidResponse || h.planCalls != 1 {
		t.Fatalf("expected bad resume rejected before handler, got code=%d env=%+v calls=%d", code, env, h.planCalls)
	}
	// Built-in vendor IDs using schema VendorId grammar (incl. underscore, e.g. acme_cloud) MUST pass (R4 P1-1).
	underscoreVendor := good
	underscoreVendor.VendorDescriptor.VendorID = "acme_cloud"
	if err := pluginsdk.ValidatePlanLaunchPayload(&underscoreVendor); err != nil {
		t.Fatalf("expected underscored builtin vendor_id acme_cloud to pass, got %v", err)
	}
	// Multi-byte Unicode within schema maxLength rune bounds MUST pass across ModelId, AbsCleanPath, Endpoint BaseURL/Headers (R4 P1-2).
	if err := pluginsdk.ValidateModelID(strings.Repeat("é", 65)); err != nil {
		t.Fatalf("expected 65-rune (130-byte) model ID to pass, got %v", err)
	}
	if err := pluginsdk.ValidateModelID(strings.Repeat("é", 129)); err == nil {
		t.Fatalf("expected 129-rune model ID to fail")
	}
	if err := pluginsdk.ValidateAbsCleanPath("/" + strings.Repeat("é", 300)); err != nil {
		t.Fatalf("expected 301-rune (601-byte) path to pass, got %v", err)
	}
	if err := pluginsdk.ValidateAbsCleanPath("/" + strings.Repeat("é", 512)); err == nil {
		t.Fatalf("expected 513-rune path to fail")
	}
	if err := pluginsdk.ValidateEndpoint(&pluginsdk.EndpointSpec{
		ProviderID: "acme",
		BaseURL:    "https://api.example.com/" + strings.Repeat("é", 300),
		Headers:    map[string]string{"X-Note": strings.Repeat("é", 600)},
	}); err != nil {
		t.Fatalf("expected Unicode endpoint URL/header within rune limits to pass, got %v", err)
	}
	if err := pluginsdk.ValidateEndpoint(&pluginsdk.EndpointSpec{
		ProviderID: "acme",
		BaseURL:    "https://api.example.com/" + strings.Repeat("é", 500),
	}); err == nil {
		t.Fatalf("expected >512-rune endpoint URL to fail")
	}
	if err := pluginsdk.ValidateEndpoint(&pluginsdk.EndpointSpec{
		ProviderID: "acme",
		BaseURL:    "https://api.example.com/v1",
		Headers:    map[string]string{"X-Note": strings.Repeat("é", 1025)},
	}); err == nil {
		t.Fatalf("expected >1024-rune endpoint header value to fail")
	}
	// 65-character hyphenated built-in vendor ID MUST fail ValidatePlanLaunchPayload (R3 P1-2).
	longVendor := good
	longVendor.VendorDescriptor.VendorID = "a" + strings.Repeat("-b", 32) // 65 chars
	if code, env := run(longVendor); code == 0 || env.OK || env.Error == nil || env.Error.Code != pluginsdk.ErrPluginInvalidResponse || h.planCalls != 1 {
		t.Fatalf("expected 65-char built-in vendor_id rejected before handler, got code=%d env=%+v calls=%d", code, env, h.planCalls)
	}
	// Explicit empty optional fields ("effort":"", "work_dir":"", "session_id":"", "hint":"") MUST fail DecodeStrictJSON / ServeHarness!
	for name, rawReq := range map[string]string{
		"empty_effort":     `{"protocol":"curator-harness-plugin/v1","op":"plan_launch","payload":{"harness":"example-cli","mode":"interactive","model":"m1","effort":"","permissions":"native","resume":{"mode":"none"},"vendor_descriptor":{"vendor_id":"openai","origin":"builtin","wire_protocol":"openai_responses","model_wire_id":"m1"}}}`,
		"empty_work_dir":   `{"protocol":"curator-harness-plugin/v1","op":"plan_launch","payload":{"harness":"example-cli","mode":"interactive","model":"m1","work_dir":"","permissions":"native","resume":{"mode":"none"},"vendor_descriptor":{"vendor_id":"openai","origin":"builtin","wire_protocol":"openai_responses","model_wire_id":"m1"}}}`,
		"empty_session_id": `{"protocol":"curator-harness-plugin/v1","op":"plan_launch","payload":{"harness":"example-cli","mode":"interactive","model":"m1","permissions":"native","resume":{"mode":"none","session_id":""},"vendor_descriptor":{"vendor_id":"openai","origin":"builtin","wire_protocol":"openai_responses","model_wire_id":"m1"}}}`,
	} {
		var out bytes.Buffer
		code := pluginsdk.ServeHarness(context.Background(), strings.NewReader(rawReq), &out, h)
		if code == 0 || h.planCalls != 1 {
			t.Fatalf("%s: expected explicit empty optional field rejected before handler, got code=%d calls=%d out=%s", name, code, h.planCalls, out.String())
		}
	}
	var errEnv pluginsdk.ResponseEnvelope
	if err := pluginsdk.DecodeStrictJSON([]byte(`{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":false,"error":{"code":"unknown_model","message":"x","hint":""}}`), pluginsdk.MaxResponseBytes, &errEnv); err == nil {
		t.Fatalf("expected explicit empty error.hint to fail DecodeStrictJSON")
	}

	// ValidateResponseEnvelope closed mutual exclusivity, non-null result, and UTF-8 rune message/hint bounds.
	okRes := json.RawMessage(`{}`)
	errObj := pluginsdk.NewPluginError(pluginsdk.ErrUnknownModel, "x", "")
	if err := pluginsdk.ValidateResponseEnvelope(&pluginsdk.ResponseEnvelope{OK: true, Result: okRes}); err != nil {
		t.Fatalf("valid ok=true envelope rejected: %v", err)
	}
	if err := pluginsdk.ValidateResponseEnvelope(&pluginsdk.ResponseEnvelope{OK: false, Error: errObj}); err != nil {
		t.Fatalf("valid ok=false envelope rejected: %v", err)
	}
	// Multi-byte Unicode within rune bounds (300 runes = 600 bytes <= 512 runes; 200 runes = 400 bytes <= 256 runes) MUST pass!
	if err := pluginsdk.ValidateResponseEnvelope(&pluginsdk.ResponseEnvelope{
		OK: false, Error: &pluginsdk.PluginError{Code: pluginsdk.ErrUnknownModel, Message: strings.Repeat("é", 300), Hint: strings.Repeat("é", 200)},
	}); err != nil {
		t.Fatalf("valid Unicode error within rune bounds rejected: %v", err)
	}
	for name, bad := range map[string]*pluginsdk.ResponseEnvelope{
		"ok_both":       {OK: true, Result: okRes, Error: errObj},
		"err_both":      {OK: false, Result: okRes, Error: errObj},
		"ok_missing":    {OK: true},
		"err_miss":      {OK: false},
		"ok_null":       {OK: true, Result: json.RawMessage(`null`)},
		"err_null":      {OK: false, Result: json.RawMessage(`null`), Error: errObj},
		"err_empty_msg": {OK: false, Error: &pluginsdk.PluginError{Code: pluginsdk.ErrUnknownModel, Message: ""}},
		"err_big_msg":   {OK: false, Error: &pluginsdk.PluginError{Code: pluginsdk.ErrUnknownModel, Message: strings.Repeat("é", 513)}},
		"err_big_hint":  {OK: false, Error: &pluginsdk.PluginError{Code: pluginsdk.ErrUnknownModel, Message: "x", Hint: strings.Repeat("é", 257)}},
	} {
		if err := pluginsdk.ValidateResponseEnvelope(bad); err == nil {
			t.Fatalf("%s: expected ValidateResponseEnvelope failure", name)
		}
	}
}

func TestValidateVendorUsage(t *testing.T) {
	fPtr := func(v float64) *float64 { return &v }
	for name, good := range map[string]*pluginsdk.VendorUsageResult{
		"full":         {Supported: true, Summary: "Pro tier: 42% left", RemainingFraction: fPtr(0.42), ResetAt: "2026-12-29T00:00:00Z"},
		"nnbsp_u202f":  {Supported: true, Summary: "50\u202f% left", RemainingFraction: fPtr(0.50), ResetAt: "2026-12-29T00:00:00.500Z"},
		"unass_u2065":  {Supported: true, Summary: "50\u2065% left", RemainingFraction: fPtr(0.50)},
		"zero_frac":    {Supported: true, RemainingFraction: fPtr(0.0)},
		"one_frac":     {Supported: true, RemainingFraction: fPtr(1.0), ResetAt: "2026-12-29T03:00:00+03:00"},
		"summary_only": {Supported: true, Summary: strings.Repeat("é", 256)},
		"reset_only":   {Supported: true, ResetAt: "2026-12-29T00:00:00Z"},
		"unsupported":  {Supported: false},
	} {
		if err := pluginsdk.ValidateVendorUsage(good); err != nil {
			t.Fatalf("%s: valid VendorUsageResult rejected: %v", name, err)
		}
	}
	for name, bad := range map[string]*pluginsdk.VendorUsageResult{
		"nil":                 nil,
		"neg_frac":            {Supported: true, RemainingFraction: fPtr(-0.01)},
		"gt_one_frac":         {Supported: true, RemainingFraction: fPtr(1.01)},
		"nan_frac":            {Supported: true, RemainingFraction: fPtr(math.NaN())},
		"inf_frac":            {Supported: true, RemainingFraction: fPtr(math.Inf(1))},
		"summary_257_runes":   {Supported: true, Summary: strings.Repeat("é", 257)},
		"summary_esc":         {Supported: true, Summary: "bad\x1b[31m"},
		"summary_csi_c1":      {Supported: true, Summary: "bad\u009b31m"},
		"summary_soft_hyphen": {Supported: true, Summary: "bad\u00adx"},
		"summary_tag_e0001":   {Supported: true, Summary: "bad\U000e0001x"},
		"summary_bidi":        {Supported: true, Summary: "bad\u202e"},
		"summary_alm_u061c":   {Supported: true, Summary: "bad\u061c"},
		"summary_linesep":     {Supported: true, Summary: "bad\u2028x"},
		"bad_reset":           {Supported: true, ResetAt: "not-a-timestamp"},
		"year_10000_utc":      {Supported: true, ResetAt: "9999-12-31T23:30:00-01:00"},
		"year_0000_utc":       {Supported: true, ResetAt: "0000-01-01T00:00:00+01:00"},
		"bad_tz_offset":       {Supported: true, ResetAt: "2026-12-29T00:00:00+24:00"},
		"lowercase_z":         {Supported: true, ResetAt: "2026-12-29T00:00:00z"},
		"long_reset":          {Supported: true, ResetAt: strings.Repeat("2", 65)},
		"unsup_with_frac":     {Supported: false, RemainingFraction: fPtr(0.5)},
		"unsup_with_reset":    {Supported: false, ResetAt: "2026-12-29T00:00:00Z"},
	} {
		if err := pluginsdk.ValidateVendorUsage(bad); err == nil {
			t.Fatalf("%s: invalid VendorUsageResult accepted", name)
		}
	}
}

func TestReservedCompactionCapabilityTokenAndFrozenEnvelopes(t *testing.T) {
	tok := pluginsdk.CapabilityContextCompactionNativeSlashV1
	if tok != "context_compaction.native_slash.v1" {
		t.Fatalf("unexpected reserved token %q", tok)
	}
	if !pluginsdk.HasCapability([]string{"interactive", tok}, tok) {
		t.Fatalf("HasCapability missed reserved token")
	}
	if pluginsdk.HasCapability([]string{"interactive"}, tok) || pluginsdk.HasCapability([]string{tok}, "") {
		t.Fatalf("HasCapability false positive")
	}

	// Reserved capability token validates cleanly under the existing frozen harness manifest grammar.
	manifestJSON := []byte(`{
		"id":"example-cli",
		"display_name":"Example CLI",
		"version":"1.0.0",
		"supported_wire_protocols":["openai_responses"],
		"supported_modes":["interactive"],
		"effort_transport":"flag",
		"capabilities":["interactive","context_compaction.native_slash.v1"]
	}`)
	var m pluginsdk.HarnessManifestResult
	if err := pluginsdk.DecodeStrictJSON(manifestJSON, pluginsdk.MaxResponseBytes, &m); err != nil {
		t.Fatalf("DecodeStrictJSON(manifest with reserved token): %v", err)
	}
	if err := pluginsdk.ValidateHarnessManifest(&m, "example-cli"); err != nil {
		t.Fatalf("ValidateHarnessManifest(reserved token): %v", err)
	}
	if !pluginsdk.HasCapability(m.Capabilities, tok) {
		t.Fatalf("decoded manifest lost reserved capability token")
	}

	// Frozen v1 envelopes MUST keep rejecting any extra compaction fields on ManifestResult and PlanLaunchResult.
	badManifest := []byte(`{
		"id":"example-cli",
		"display_name":"Example CLI",
		"version":"1.0.0",
		"supported_wire_protocols":["openai_responses"],
		"supported_modes":["interactive"],
		"effort_transport":"flag",
		"capabilities":["interactive","context_compaction.native_slash.v1"],
		"compaction":{"command":"/compact"}
	}`)
	var mBad pluginsdk.HarnessManifestResult
	if err := pluginsdk.DecodeStrictJSON(badManifest, pluginsdk.MaxResponseBytes, &mBad); err == nil {
		t.Fatalf("ManifestResult accepted unknown compaction field (frozen schema violation)")
	}
	badPlan := []byte(`{
		"harness":"example-cli",
		"binary":"/usr/bin/true",
		"argv":["--model","m1"],
		"model":"m1",
		"permission_mode":"native",
		"compaction":{"action":"native_slash"}
	}`)
	var pBad pluginsdk.PlanLaunchResult
	if err := pluginsdk.DecodeStrictJSON(badPlan, pluginsdk.MaxResponseBytes, &pBad); err == nil {
		t.Fatalf("PlanLaunchResult accepted unknown compaction field (frozen schema violation)")
	}
}
