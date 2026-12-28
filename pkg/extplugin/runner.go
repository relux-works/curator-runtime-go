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
	"slices"
	"strings"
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

type subprocessOpts struct {
	explicitEnv            []string
	unconditionalGroupKill bool
	startedOut             *bool
	teardownDeadline       time.Time
}

func mergeExplicitEnv(base []string, extra map[string]string, pinned map[string]string) []string {
	entries := make([]string, 0, len(base)+len(extra)+len(pinned))
	blocked := make(map[string]bool, len(extra)+len(pinned))
	for k := range extra {
		blocked[k] = true
	}
	for k := range pinned {
		blocked[k] = true
	}
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || blocked[k] {
			continue
		}
		entries = append(entries, entry)
	}
	extraKeys := make([]string, 0, len(extra))
	for k := range extra {
		if _, isPinned := pinned[k]; !isPinned {
			extraKeys = append(extraKeys, k)
		}
	}
	slices.Sort(extraKeys)
	for _, k := range extraKeys {
		entries = append(entries, k+"="+extra[k])
	}
	pinKeys := make([]string, 0, len(pinned))
	for k := range pinned {
		pinKeys = append(pinKeys, k)
	}
	slices.Sort(pinKeys)
	for _, k := range pinKeys {
		entries = append(entries, k+"="+pinned[k])
	}
	return entries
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
	return invokeSubprocessOpts(ctx, curatorHome, binaryPath, expectedSHA256, timeout, protocol, op, payload, extraEnv, validErrCode, dst, subprocessOpts{})
}

func invokeSubprocessOpts(
	ctx context.Context,
	curatorHome string,
	binaryPath, expectedSHA256 string,
	timeout time.Duration,
	protocol, op string,
	payload any,
	extraEnv map[string]string,
	validErrCode func(string) bool,
	dst any,
	opts subprocessOpts,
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
	if opts.explicitEnv != nil {
		cmd.Env = mergeExplicitEnv(opts.explicitEnv, extraEnv, map[string]string{
			"BROWSER":    "/usr/bin/false",
			"NO_BROWSER": "1",
		})
	} else {
		cmd.Env = minimalPluginEnv(extraEnv)
	}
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
	if opts.startedOut != nil {
		*opts.startedOut = true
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

	type drainResult struct {
		data     []byte
		overflow bool
	}
	stdoutCh := make(chan drainResult, 1)
	stderrCh := make(chan drainResult, 1)
	go func(ch chan<- drainResult) {
		raw, _ := io.ReadAll(io.LimitReader(stdoutPipe, pluginsdk.MaxResponseBytes+1))
		if len(raw) > pluginsdk.MaxResponseBytes {
			killGroup()
			ch <- drainResult{overflow: true}
			return
		}
		ch <- drainResult{data: raw}
	}(stdoutCh)
	go func(ch chan<- drainResult) {
		raw, _ := io.ReadAll(io.LimitReader(stderrPipe, pluginsdk.MaxStderrBytes+1))
		if len(raw) > pluginsdk.MaxStderrBytes {
			killGroup()
			ch <- drainResult{overflow: true}
			return
		}
		ch <- drainResult{data: raw}
	}(stderrCh)

	waitCh := make(chan error, 1)
	go func(ch chan<- error) {
		ch <- cmd.Wait()
	}(waitCh)

	var waitErr error
	var stdoutRes, stderrRes drainResult
	exited, stdoutDone, stderrDone := false, false, false
	timedOut := false
	for !exited || !stdoutDone || !stderrDone {
		select {
		case waitErr = <-waitCh:
			exited = true
			waitCh = nil
			if opts.unconditionalGroupKill {
				killGroup()
			}
		case stdoutRes = <-stdoutCh:
			stdoutDone = true
			stdoutCh = nil
		case stderrRes = <-stderrCh:
			stderrDone = true
			stderrCh = nil
		case <-runCtx.Done():
			timedOut = true
			killGroup()
			goto drain
		}
	}
drain:
	if !exited || !stdoutDone || !stderrDone || opts.unconditionalGroupKill {
		killGroup()
	}
	if !exited || !stdoutDone || !stderrDone {
		graceDur := pluginReapGrace
		if !opts.teardownDeadline.IsZero() {
			rem := time.Until(opts.teardownDeadline)
			if rem < 0 {
				rem = 0
			}
			if rem < graceDur {
				graceDur = rem
			}
		}
		grace := time.NewTimer(graceDur)
		for !exited || !stdoutDone || !stderrDone {
			select {
			case waitErr = <-waitCh:
				exited = true
				waitCh = nil
				killGroup()
			case stdoutRes = <-stdoutCh:
				stdoutDone = true
				stdoutCh = nil
			case stderrRes = <-stderrCh:
				stderrDone = true
				stderrCh = nil
			case <-grace.C:
				_ = stdoutPipe.Close()
				_ = stderrPipe.Close()
				goto doneDrain
			}
		}
		if !grace.Stop() {
			select {
			case <-grace.C:
			default:
			}
		}
	}
doneDrain:
	teardownIncomplete := !exited || !stdoutDone || !stderrDone
	stdoutBuf := stdoutRes.data
	stderrBuf := stderrRes.data
	stdoutOverflow := stdoutRes.overflow
	stderrOverflow := stderrRes.overflow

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
	if teardownIncomplete {
		return pluginsdk.NewPluginError(pluginsdk.ErrPluginExecFailed, "plugin teardown incomplete", "")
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

// UsageInvocation carries explicit non-ambient environment inputs for usage-op
// external vendor plugin execution (SPEC-006 CR-USAGE-005).
type UsageInvocation struct {
	BaseEnv          []string
	HostEnv          []string
	HostAuthPresent  map[string]bool
	DeniedEnvKeys    map[string]bool
	TeardownDeadline time.Time
}

// UsageCallResult carries a validated VendorUsageResult alongside exact
// forwarded secret values for downstream privacy auditing.
type UsageCallResult struct {
	Result           pluginsdk.VendorUsageResult
	AuthPresent      map[string]bool
	ForwardedSecrets []string
}

// CallVendorManifestForUsage invokes a vendor plugin's "manifest" op using an
// explicit non-ambient environment with browser suppression and unconditional
// process-group teardown (SPEC-006 CR-USAGE-005).
func (r *EffectiveRegistry) CallVendorManifestForUsage(ctx context.Context, id string, baseEnv []string) (pluginsdk.VendorManifestResult, error) {
	return r.CallVendorManifestForUsageWithDeadline(ctx, id, baseEnv, time.Time{})
}

// CallVendorManifestForUsageWithDeadline executes CallVendorManifestForUsage
// bounded by a shared absolute teardown deadline.
func (r *EffectiveRegistry) CallVendorManifestForUsageWithDeadline(ctx context.Context, id string, baseEnv []string, teardownDeadline time.Time) (pluginsdk.VendorManifestResult, error) {
	entry, ok := r.Plugins.Vendors[id]
	if !ok {
		return pluginsdk.VendorManifestResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("unknown vendor plugin %q", id), "")
	}
	if !entry.IsEnabled() {
		return pluginsdk.VendorManifestResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("vendor plugin %q is disabled", id), "")
	}
	if baseEnv == nil {
		baseEnv = []string{}
	}
	var out pluginsdk.VendorManifestResult
	err := invokeSubprocessOpts(ctx, r.CuratorHome, entry.Binary, entry.SHA256,
		time.Duration(entry.EffectiveTimeoutSeconds())*time.Second,
		pluginsdk.VendorProtocolV1, "manifest", map[string]any{}, nil, pluginsdk.ValidVendorErrorCode, &out,
		subprocessOpts{explicitEnv: baseEnv, unconditionalGroupKill: true, teardownDeadline: teardownDeadline})
	if err != nil {
		return pluginsdk.VendorManifestResult{}, err
	}
	if err := pluginsdk.ValidateVendorManifest(&out, id); err != nil {
		return pluginsdk.VendorManifestResult{}, err
	}
	return out, nil
}

// CallVendorUsage invokes and validates an external vendor plugin's optional
// "usage" op. It refuses with ErrUsageUnsupported without spawning any process
// when manifest.SupportsUsage is false, forwards authorized secret env ONLY
// when entry.EffectiveAllowUsageEnv() is true, always pins browser suppression,
// and applies unconditional process-group teardown (SPEC-004 & SPEC-006).
func (r *EffectiveRegistry) CallVendorUsage(ctx context.Context, id string, manifest *pluginsdk.VendorManifestResult, inv UsageInvocation) (UsageCallResult, error) {
	entry, ok := r.Plugins.Vendors[id]
	if !ok {
		return UsageCallResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("unknown vendor plugin %q", id), "")
	}
	if !entry.IsEnabled() {
		return UsageCallResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("vendor plugin %q is disabled", id), "")
	}
	if manifest == nil || !manifest.SupportsUsage {
		return UsageCallResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUsageUnsupported, "vendor plugin does not advertise usage support", "")
	}

	authorized := intersectUsageAuthEnv(entry.AllowedAuthEnv, manifest.AuthEnvVars, inv.DeniedEnvKeys)
	authPresent := make(map[string]bool, len(authorized))
	hostLookup := makeEnvLookup(inv.HostEnv)
	for _, k := range authorized {
		if inv.HostAuthPresent != nil {
			authPresent[k] = inv.HostAuthPresent[k]
		} else {
			_, present := hostLookup(k)
			authPresent[k] = present
		}
	}

	var extraEnv map[string]string
	var forwardedSecrets []string
	if entry.EffectiveAllowUsageEnv() && len(authorized) > 0 {
		extraEnv = make(map[string]string, len(authorized))
		for _, k := range authorized {
			if val, present := hostLookup(k); present {
				extraEnv[k] = val
				if val != "" {
					forwardedSecrets = append(forwardedSecrets, val)
				}
			}
		}
	}
	baseEnv := inv.BaseEnv
	if baseEnv == nil {
		baseEnv = []string{}
	}

	meta := UsageCallResult{
		AuthPresent:      authPresent,
		ForwardedSecrets: forwardedSecrets,
	}
	started := false
	var out pluginsdk.VendorUsageResult
	err := invokeSubprocessOpts(ctx, r.CuratorHome, entry.Binary, entry.SHA256,
		time.Duration(entry.EffectiveTimeoutSeconds())*time.Second,
		pluginsdk.VendorProtocolV1, "usage", pluginsdk.VendorUsagePayload{
			Config:      entry.Config,
			AuthPresent: authPresent,
		}, extraEnv, pluginsdk.ValidVendorErrorCode, &out,
		subprocessOpts{
			explicitEnv:            baseEnv,
			unconditionalGroupKill: true,
			startedOut:             &started,
			teardownDeadline:       inv.TeardownDeadline,
		})
	if err != nil {
		// Preserve ForwardedSecrets ONLY when cmd.Start actually executed with
		// those values; pre-start staging/custody/cancellation failures never
		// exposed secrets to any subprocess.
		if started {
			return meta, err
		}
		return UsageCallResult{AuthPresent: authPresent}, err
	}
	if err := pluginsdk.ValidateVendorUsage(&out); err != nil {
		return meta, err
	}
	meta.Result = out
	return meta, nil
}

func intersectUsageAuthEnv(allowedByOp, declaredByManifest []string, denied map[string]bool) []string {
	out := make([]string, 0)
	for _, k := range intersectAuthEnv(allowedByOp, declaredByManifest) {
		if denied[k] || isUsageReservedBaselineEnv(k) {
			continue
		}
		out = append(out, k)
	}
	return out
}

func isUsageReservedBaselineEnv(k string) bool {
	switch strings.ToUpper(k) {
	case "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL",
		"LC_COLLATE", "LC_CTYPE", "LC_MESSAGES", "LC_MONETARY", "LC_NUMERIC", "LC_TIME",
		"BROWSER", "NO_BROWSER":
		return true
	default:
		return false
	}
}

func makeEnvLookup(env []string) func(string) (string, bool) {
	if env == nil {
		return os.LookupEnv
	}
	m := make(map[string]string, len(env))
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok {
			m[k] = v
		}
	}
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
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
