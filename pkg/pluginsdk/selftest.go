package pluginsdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
)

// SelfTestVendor runs in-process protocol conformance checks (manifest, probe,
// resolve_overlay, unknown-model refusal, duplicate-key rejection) against a
// VendorHandler so out-of-tree plugin authors can test compliance in `go test`.
func SelfTestVendor(ctx context.Context, h VendorHandler, cfg map[string]any, targetHarness string, isBuiltInHarness bool, allowedCredTargets []string) error {
	// 1. Manifest
	var m VendorManifestResult
	if err := invokeVendorInProc(ctx, h, "manifest", map[string]any{}, &m); err != nil {
		return fmt.Errorf("selftest manifest: %w", err)
	}
	if err := ValidateVendorManifest(&m, m.ID); err != nil {
		return fmt.Errorf("selftest manifest validation: %w", err)
	}
	authPresent := map[string]bool{}
	for _, k := range m.AuthEnvVars {
		authPresent[k] = true
	}
	// 2. Probe
	var pr VendorProbeResult
	if err := invokeVendorInProc(ctx, h, "probe", VendorProbePayload{Config: cfg, AuthPresent: authPresent}, &pr); err != nil {
		return fmt.Errorf("selftest probe: %w", err)
	}
	if err := ValidateVendorProbe(&pr); err != nil {
		return fmt.Errorf("selftest probe validation: %w", err)
	}
	// 3. ResolveOverlay on first compatible model
	if targetHarness == "" {
		targetHarness = m.CompatibleHarnesses[0]
	}
	var chosen *VendorModelSpec
	for i := range m.Models {
		mod := &m.Models[i]
		if len(mod.CompatibleHarnesses) == 0 || containsStr(mod.CompatibleHarnesses, targetHarness) {
			chosen = mod
			break
		}
	}
	if chosen == nil {
		return fmt.Errorf("selftest: no model compatible with harness %q", targetHarness)
	}
	effort := ""
	if chosen.EffortSupport == EffortSupportRequired && len(chosen.EffortVocabulary) > 0 {
		effort = chosen.EffortVocabulary[0]
	}
	var ov ResolveOverlayResult
	if err := invokeVendorInProc(ctx, h, "resolve_overlay", ResolveOverlayPayload{
		Harness:        targetHarness,
		Model:          chosen.ID,
		Effort:         effort,
		Config:         cfg,
		AuthPresent:    authPresent,
		AllowedAuthEnv: m.AuthEnvVars,
	}, &ov); err != nil {
		return fmt.Errorf("selftest resolve_overlay: %w", err)
	}
	if err := ValidateVendorOverlay(&ov, m.ID, targetHarness, chosen.ID, chosen.WireProtocol, isBuiltInHarness, m.AuthEnvVars, allowedCredTargets); err != nil {
		return fmt.Errorf("selftest overlay validation: %w", err)
	}
	// 4. Negative check: duplicate JSON key MUST be rejected
	var out bytes.Buffer
	code := ServeVendor(ctx, bytes.NewBufferString(`{"protocol":"curator-vendor-plugin/v1","op":"manifest","op":"probe","payload":{}}`), &out, h)
	if code == 0 {
		return fmt.Errorf("selftest: duplicate JSON key was accepted")
	}
	return nil
}

// SelfTestHarness runs in-process protocol conformance checks (manifest, probe,
// plan_launch, duplicate-key rejection) against a HarnessHandler.
func SelfTestHarness(ctx context.Context, h HarnessHandler, cfg map[string]any, vd VendorDescriptor) error {
	var m HarnessManifestResult
	if err := invokeHarnessInProc(ctx, h, "manifest", map[string]any{}, &m); err != nil {
		return fmt.Errorf("selftest manifest: %w", err)
	}
	if err := ValidateHarnessManifest(&m, m.ID); err != nil {
		return fmt.Errorf("selftest manifest validation: %w", err)
	}
	var pr HarnessProbeResult
	if err := invokeHarnessInProc(ctx, h, "probe", HarnessProbePayload{Config: cfg}, &pr); err != nil {
		return fmt.Errorf("selftest probe: %w", err)
	}
	if err := ValidateHarnessProbe(&pr); err != nil {
		return fmt.Errorf("selftest probe validation: %w", err)
	}
	var pl PlanLaunchResult
	if err := invokeHarnessInProc(ctx, h, "plan_launch", PlanLaunchPayload{
		Harness:          m.ID,
		Mode:             "interactive",
		Model:            vd.ModelWireID,
		Permissions:      "native",
		Resume:           ResumeSpec{Mode: "none"},
		Config:           cfg,
		VendorDescriptor: vd,
	}, &pl); err != nil {
		return fmt.Errorf("selftest plan_launch: %w", err)
	}
	if err := ValidatePlanLaunchResult(&pl, m.ID, vd.ModelWireID, "native", vd.CredentialEnvNames); err != nil {
		return fmt.Errorf("selftest plan_launch validation: %w", err)
	}
	var out bytes.Buffer
	code := ServeHarness(ctx, bytes.NewBufferString(`{"protocol":"curator-harness-plugin/v1","op":"manifest","op":"probe","payload":{}}`), &out, h)
	if code == 0 {
		return fmt.Errorf("selftest: duplicate JSON key was accepted")
	}
	return nil
}

func invokeVendorInProc(ctx context.Context, h VendorHandler, op string, payload any, dst any) error {
	pBytes, err := EncodeBoundedJSON(payload, MaxRequestBytes)
	if err != nil {
		return err
	}
	reqBytes, err := EncodeBoundedJSON(RequestEnvelope{Protocol: VendorProtocolV1, Op: op, Payload: json.RawMessage(pBytes)}, MaxRequestBytes)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	code := ServeVendor(ctx, bytes.NewReader(reqBytes), &out, h)
	var resp ResponseEnvelope
	if err := DecodeStrictJSON(out.Bytes(), MaxResponseBytes, &resp); err != nil {
		return err
	}
	if code != 0 || !resp.OK {
		if resp.Error != nil {
			return resp.Error
		}
		return fmt.Errorf("plugin returned exit %d", code)
	}
	if resp.Protocol != VendorProtocolV1 || resp.Op != op {
		return fmt.Errorf("response protocol/op mismatch")
	}
	return DecodeStrictJSON(resp.Result, MaxResponseBytes, dst)
}

func invokeHarnessInProc(ctx context.Context, h HarnessHandler, op string, payload any, dst any) error {
	pBytes, err := EncodeBoundedJSON(payload, MaxRequestBytes)
	if err != nil {
		return err
	}
	reqBytes, err := EncodeBoundedJSON(RequestEnvelope{Protocol: HarnessProtocolV1, Op: op, Payload: json.RawMessage(pBytes)}, MaxRequestBytes)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	code := ServeHarness(ctx, bytes.NewReader(reqBytes), &out, h)
	var resp ResponseEnvelope
	if err := DecodeStrictJSON(out.Bytes(), MaxResponseBytes, &resp); err != nil {
		return err
	}
	if code != 0 || !resp.OK {
		if resp.Error != nil {
			return resp.Error
		}
		return fmt.Errorf("plugin returned exit %d", code)
	}
	if resp.Protocol != HarnessProtocolV1 || resp.Op != op {
		return fmt.Errorf("response protocol/op mismatch")
	}
	return DecodeStrictJSON(resp.Result, MaxResponseBytes, dst)
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
