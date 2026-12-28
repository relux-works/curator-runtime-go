package extplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"golang.org/x/sys/unix"
)

const pluginReapGrace = 2 * time.Second

// testBeforeStart is nil in production and used strictly by whitebox tests to
// exercise cancellation during process preparation immediately before cmd.Start.
var testBeforeStart func()

// minimalPluginEnv builds a clean minimal baseline environment for plugin
// subprocesses (zero ambient credentials or unrelated secrets).
func minimalPluginEnv(extra map[string]string) []string {
	allow := []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL"}
	out := make([]string, 0, len(allow)+len(extra))
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	for k, v := range extra {
		out = append(out, k+"="+v)
	}
	return out
}

// invokeSubprocess executes a verified staged plugin binary with Setpgid: true,
// concurrent bounded stdout (1 MiB) and stderr (64 KiB) drains, hard deadline,
// SIGKILL -pgid teardown, and deterministic refusal precedence (SPEC-004 §2).
func invokeSubprocess(
	ctx context.Context,
	curatorHome string,
	binaryPath, expectedSHA256 string,
	timeout time.Duration,
	protocol, op string,
	payload any,
	extraEnv map[string]string,
	validErrCode func(string) bool,
	dst any,
) error {
	if err := ctx.Err(); err != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginTimeout, "plugin invocation cancelled before dispatch", "")
	}
	pBytes, err := pluginsdk.EncodeBoundedJSON(payload, pluginsdk.MaxRequestBytes)
	if err != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginRequestTooLarge, "plugin request payload exceeds 256 KiB", "")
	}
	reqBytes, err := pluginsdk.EncodeBoundedJSONLine(pluginsdk.RequestEnvelope{
		Protocol: protocol,
		Op:       op,
		Payload:  json.RawMessage(pBytes),
	}, pluginsdk.MaxRequestBytes)
	if err != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginRequestTooLarge, "plugin request frame exceeds 256 KiB", "")
	}

	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 10 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	staged, err := VerifyAndStageBinaryContext(runCtx, curatorHome, binaryPath, expectedSHA256)
	if err != nil {
		return err
	}
	defer staged.Cleanup()

	if err := runCtx.Err(); err != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginTimeout, "plugin invocation cancelled before process start", "")
	}

	cmd := exec.Command(staged.Path)
	cmd.Env = minimalPluginEnv(extraEnv)
	cmd.Stdin = bytes.NewReader(reqBytes)
	cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}

	stdoutPipe, stdoutW, err := os.Pipe()
	if err != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginExecFailed, "stdout pipe failed", "")
	}
	stderrPipe, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutPipe.Close()
		_ = stdoutW.Close()
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginExecFailed, "stderr pipe failed", "")
	}
	closeAllPipes := func() {
		_ = stdoutPipe.Close()
		_ = stdoutW.Close()
		_ = stderrPipe.Close()
		_ = stderrW.Close()
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	if testBeforeStart != nil {
		testBeforeStart()
	}
	if err := runCtx.Err(); err != nil {
		closeAllPipes()
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginTimeout, "plugin invocation cancelled before process start", "")
	}
	if err := cmd.Start(); err != nil {
		closeAllPipes()
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginExecFailed, fmt.Sprintf("start plugin failed: %v", err), "")
	}
	// Close child write-ends in parent immediately so EOF arrives cleanly on child exit.
	_ = stdoutW.Close()
	_ = stderrW.Close()
	defer func() {
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
	}()
	pgid := cmd.Process.Pid
	killGroup := func() {
		if pgid > 0 {
			_ = unix.Kill(-pgid, unix.SIGKILL)
		}
	}

	var stdoutBuf, stderrBuf []byte
	var stdoutOverflow, stderrOverflow bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		raw, _ := io.ReadAll(io.LimitReader(stdoutPipe, pluginsdk.MaxResponseBytes+1))
		if len(raw) > pluginsdk.MaxResponseBytes {
			stdoutOverflow = true
			killGroup()
			return
		}
		stdoutBuf = raw
	}()
	go func() {
		defer wg.Done()
		raw, _ := io.ReadAll(io.LimitReader(stderrPipe, pluginsdk.MaxStderrBytes+1))
		if len(raw) > pluginsdk.MaxStderrBytes {
			stderrOverflow = true
			killGroup()
			return
		}
		stderrBuf = raw
	}()

	waitCh := make(chan error, 1)
	go func() {
		wg.Wait()
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-waitCh:
	case <-runCtx.Done():
		timedOut = true
		killGroup()
		select {
		case waitErr = <-waitCh:
		case <-time.After(pluginReapGrace):
		}
	}

	// Deterministic refusal precedence (SPEC-004 CR-VPLUG-002 #4):
	// 1. plugin_timeout
	if timedOut {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginTimeout, fmt.Sprintf("plugin timed out after %s", timeout), "")
	}
	// 2. plugin_response_too_large
	if stdoutOverflow {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginResponseTooLarge, "plugin stdout exceeded 1 MiB limit", "")
	}
	// 3. plugin_stderr_too_large
	if stderrOverflow {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginStderrTooLarge, "plugin stderr exceeded 64 KiB limit", "")
	}

	// 4. Decode response frame (valid on both exit 0 and structured non-zero error)
	var resp pluginsdk.ResponseEnvelope
	decodeErr := pluginsdk.DecodeStrictJSON(stdoutBuf, pluginsdk.MaxResponseBytes, &resp)
	if waitErr != nil {
		if decodeErr == nil {
			if resp.Protocol != protocol || (resp.Op != op && resp.Op != "unknown") {
				return pluginsdk.NewPluginError(pluginsdk.ErrPluginProtocolMismatch, fmt.Sprintf("response protocol/op mismatch: got (%q,%q), want (%q,%q)", resp.Protocol, resp.Op, protocol, op), "")
			}
			if err := pluginsdk.ValidateResponseEnvelope(&resp); err != nil {
				return err
			}
			if !resp.OK && resp.Error != nil && validErrCode(resp.Error.Code) {
				return pluginsdk.NewPluginError(resp.Error.Code, resp.Error.Message, resp.Error.Hint)
			}
		}
		detail := pluginsdk.SanitizeDiagnostic(string(stderrBuf), 256)
		if detail == "" {
			detail = waitErr.Error()
		}
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginExecFailed, fmt.Sprintf("plugin exited non-zero: %s", detail), "")
	}
	if decodeErr != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginInvalidResponse, fmt.Sprintf("invalid plugin response JSON: %v", decodeErr), "")
	}
	if resp.Protocol != protocol || resp.Op != op {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginProtocolMismatch, fmt.Sprintf("response protocol/op mismatch: got (%q,%q), want (%q,%q)", resp.Protocol, resp.Op, protocol, op), "")
	}
	if err := pluginsdk.ValidateResponseEnvelope(&resp); err != nil {
		return err
	}
	if !resp.OK {
		if resp.Error != nil && validErrCode(resp.Error.Code) {
			return pluginsdk.NewPluginError(resp.Error.Code, resp.Error.Message, resp.Error.Hint)
		}
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginInvalidResponse, "plugin returned ok=false with invalid error object", "")
	}
	if dst != nil {
		if err := pluginsdk.DecodeStrictJSON(resp.Result, pluginsdk.MaxResponseBytes, dst); err != nil {
			return pluginsdk.NewPluginError(pluginsdk.ErrPluginInvalidResponse, fmt.Sprintf("invalid plugin result payload: %v", err), "")
		}
	}
	return nil
}

// CallVendorManifest invokes and validates a vendor plugin's "manifest" op.
func (r *EffectiveRegistry) CallVendorManifest(ctx context.Context, id string) (pluginsdk.VendorManifestResult, error) {
	entry, ok := r.Plugins.Vendors[id]
	if !ok {
		return pluginsdk.VendorManifestResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("unknown vendor plugin %q", id), "")
	}
	if !entry.IsEnabled() {
		return pluginsdk.VendorManifestResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("vendor plugin %q is disabled", id), "")
	}
	var out pluginsdk.VendorManifestResult
	err := invokeSubprocess(ctx, r.CuratorHome, entry.Binary, entry.SHA256,
		time.Duration(entry.EffectiveTimeoutSeconds())*time.Second,
		pluginsdk.VendorProtocolV1, "manifest", map[string]any{}, nil, pluginsdk.ValidVendorErrorCode, &out)
	if err != nil {
		return pluginsdk.VendorManifestResult{}, err
	}
	if err := pluginsdk.ValidateVendorManifest(&out, id); err != nil {
		return pluginsdk.VendorManifestResult{}, err
	}
	return out, nil
}

// CallVendorProbe invokes and validates a vendor plugin's presence-only "probe" op.
func (r *EffectiveRegistry) CallVendorProbe(ctx context.Context, id string, manifest *pluginsdk.VendorManifestResult, hostAuthPresent map[string]bool) (pluginsdk.VendorProbeResult, error) {
	entry, ok := r.Plugins.Vendors[id]
	if !ok {
		return pluginsdk.VendorProbeResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("unknown vendor plugin %q", id), "")
	}
	if !entry.IsEnabled() {
		return pluginsdk.VendorProbeResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("vendor plugin %q is disabled", id), "")
	}
	authPresent := intersectAuthPresent(entry.AllowedAuthEnv, manifest.AuthEnvVars, hostAuthPresent)
	var out pluginsdk.VendorProbeResult
	err := invokeSubprocess(ctx, r.CuratorHome, entry.Binary, entry.SHA256,
		time.Duration(entry.EffectiveTimeoutSeconds())*time.Second,
		pluginsdk.VendorProtocolV1, "probe", pluginsdk.VendorProbePayload{
			Config:      entry.Config,
			AuthPresent: authPresent,
		}, nil, pluginsdk.ValidVendorErrorCode, &out)
	if err != nil {
		return pluginsdk.VendorProbeResult{}, err
	}
	if err := pluginsdk.ValidateVendorProbe(&out); err != nil {
		return pluginsdk.VendorProbeResult{}, err
	}
	return out, nil
}

// CallVendorResolveOverlay invokes and validates a vendor plugin's "resolve_overlay" op.
func (r *EffectiveRegistry) CallVendorResolveOverlay(
	ctx context.Context,
	id string,
	manifest *pluginsdk.VendorManifestResult,
	modelSpec *pluginsdk.VendorModelSpec,
	harness, effort string,
	isBuiltInHarness bool,
	allowedCredTargets []string,
	hostAuthPresent map[string]bool,
) (pluginsdk.ResolveOverlayResult, error) {
	entry, ok := r.Plugins.Vendors[id]
	if !ok {
		return pluginsdk.ResolveOverlayResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("unknown vendor plugin %q", id), "")
	}
	if !entry.IsEnabled() {
		return pluginsdk.ResolveOverlayResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("vendor plugin %q is disabled", id), "")
	}
	authorized := intersectAuthEnv(entry.AllowedAuthEnv, manifest.AuthEnvVars)
	authPresent := intersectAuthPresent(entry.AllowedAuthEnv, manifest.AuthEnvVars, hostAuthPresent)
	var out pluginsdk.ResolveOverlayResult
	err := invokeSubprocess(ctx, r.CuratorHome, entry.Binary, entry.SHA256,
		time.Duration(entry.EffectiveTimeoutSeconds())*time.Second,
		pluginsdk.VendorProtocolV1, "resolve_overlay", pluginsdk.ResolveOverlayPayload{
			Harness:        harness,
			Model:          modelSpec.ID,
			Effort:         effort,
			Config:         entry.Config,
			AuthPresent:    authPresent,
			AllowedAuthEnv: authorized,
		}, nil, pluginsdk.ValidVendorErrorCode, &out)
	if err != nil {
		return pluginsdk.ResolveOverlayResult{}, err
	}
	if err := pluginsdk.ValidateVendorOverlay(&out, id, harness, modelSpec.ID, modelSpec.WireProtocol, isBuiltInHarness, authorized, allowedCredTargets); err != nil {
		return pluginsdk.ResolveOverlayResult{}, err
	}
	return out, nil
}

// CallHarnessManifest invokes and validates a harness plugin's "manifest" op.
func (r *EffectiveRegistry) CallHarnessManifest(ctx context.Context, id string) (pluginsdk.HarnessManifestResult, error) {
	entry, ok := r.Plugins.Harnesses[id]
	if !ok {
		return pluginsdk.HarnessManifestResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnknownHarness, fmt.Sprintf("unknown harness plugin %q", id), "")
	}
	if !entry.IsEnabled() {
		return pluginsdk.HarnessManifestResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("harness plugin %q is disabled", id), "")
	}
	var out pluginsdk.HarnessManifestResult
	err := invokeSubprocess(ctx, r.CuratorHome, entry.Binary, entry.SHA256,
		time.Duration(entry.EffectiveTimeoutSeconds())*time.Second,
		pluginsdk.HarnessProtocolV1, "manifest", map[string]any{}, nil, pluginsdk.ValidHarnessErrorCode, &out)
	if err != nil {
		return pluginsdk.HarnessManifestResult{}, err
	}
	if err := pluginsdk.ValidateHarnessManifest(&out, id); err != nil {
		return pluginsdk.HarnessManifestResult{}, err
	}
	return out, nil
}

// CallHarnessProbe invokes and validates a harness plugin's "probe" op.
func (r *EffectiveRegistry) CallHarnessProbe(ctx context.Context, id string) (pluginsdk.HarnessProbeResult, error) {
	entry, ok := r.Plugins.Harnesses[id]
	if !ok {
		return pluginsdk.HarnessProbeResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnknownHarness, fmt.Sprintf("unknown harness plugin %q", id), "")
	}
	if !entry.IsEnabled() {
		return pluginsdk.HarnessProbeResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("harness plugin %q is disabled", id), "")
	}
	var out pluginsdk.HarnessProbeResult
	err := invokeSubprocess(ctx, r.CuratorHome, entry.Binary, entry.SHA256,
		time.Duration(entry.EffectiveTimeoutSeconds())*time.Second,
		pluginsdk.HarnessProtocolV1, "probe", pluginsdk.HarnessProbePayload{Config: entry.Config}, nil, pluginsdk.ValidHarnessErrorCode, &out)
	if err != nil {
		return pluginsdk.HarnessProbeResult{}, err
	}
	if err := pluginsdk.ValidateHarnessProbe(&out); err != nil {
		return pluginsdk.HarnessProbeResult{}, err
	}
	return out, nil
}

// CallHarnessPlanLaunch invokes and validates a harness plugin's "plan_launch" op
// including final-launch binary custody verification.
func (r *EffectiveRegistry) CallHarnessPlanLaunch(ctx context.Context, id string, req pluginsdk.PlanLaunchPayload) (pluginsdk.PlanLaunchResult, error) {
	entry, ok := r.Plugins.Harnesses[id]
	if !ok {
		return pluginsdk.PlanLaunchResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnknownHarness, fmt.Sprintf("unknown harness plugin %q", id), "")
	}
	if !entry.IsEnabled() {
		return pluginsdk.PlanLaunchResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("harness plugin %q is disabled", id), "")
	}
	req.Config = entry.Config
	if err := pluginsdk.ValidatePlanLaunchPayload(&req); err != nil {
		return pluginsdk.PlanLaunchResult{}, err
	}
	var out pluginsdk.PlanLaunchResult
	err := invokeSubprocess(ctx, r.CuratorHome, entry.Binary, entry.SHA256,
		time.Duration(entry.EffectiveTimeoutSeconds())*time.Second,
		pluginsdk.HarnessProtocolV1, "plan_launch", req, nil, pluginsdk.ValidHarnessErrorCode, &out)
	if err != nil {
		return pluginsdk.PlanLaunchResult{}, err
	}
	if err := pluginsdk.ValidatePlanLaunchResult(&out, id, req.Model, req.Permissions, req.VendorDescriptor.CredentialEnvNames); err != nil {
		return pluginsdk.PlanLaunchResult{}, err
	}
	if err := VerifyLaunchBinaryCustody(out.Binary); err != nil {
		return pluginsdk.PlanLaunchResult{}, err
	}
	return out, nil
}

func intersectAuthEnv(allowedByOp, declaredByManifest []string) []string {
	out := make([]string, 0)
	for _, k := range declaredByManifest {
		if containsString(allowedByOp, k) && !pluginsdk.IsForbiddenAuthGrantEnv(k) {
			out = append(out, k)
		}
	}
	return out
}

func intersectAuthPresent(allowedByOp, declaredByManifest []string, hostAuthPresent map[string]bool) map[string]bool {
	out := map[string]bool{}
	for _, k := range intersectAuthEnv(allowedByOp, declaredByManifest) {
		if hostAuthPresent != nil {
			out[k] = hostAuthPresent[k]
		} else {
			_, present := os.LookupEnv(k)
			out[k] = present
		}
	}
	return out
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// AsPluginError unwraps err into *pluginsdk.PluginError when present.
func AsPluginError(err error) (*pluginsdk.PluginError, bool) {
	var pe *pluginsdk.PluginError
	if errors.As(err, &pe) && pe != nil {
		return pe, true
	}
	return nil, false
}
