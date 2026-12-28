package pluginsdk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
)

// VendorHandler is implemented by external curator-vendor-plugin/v1 binaries.
type VendorHandler interface {
	Manifest(ctx context.Context) (VendorManifestResult, error)
	Probe(ctx context.Context, req VendorProbePayload) (VendorProbeResult, error)
	ResolveOverlay(ctx context.Context, req ResolveOverlayPayload) (ResolveOverlayResult, error)
	Usage(ctx context.Context, req VendorUsagePayload) (VendorUsageResult, error)
}

// HarnessHandler is implemented by external curator-harness-plugin/v1 binaries.
type HarnessHandler interface {
	Manifest(ctx context.Context) (HarnessManifestResult, error)
	Probe(ctx context.Context, req HarnessProbePayload) (HarnessProbeResult, error)
	PlanLaunch(ctx context.Context, req PlanLaunchPayload) (PlanLaunchResult, error)
}

// ServeVendor executes one single-shot curator-vendor-plugin/v1 request from r
// and writes the framed JSON response to w, returning process exit code 0 on
// success or 1 on error.
func ServeVendor(ctx context.Context, r io.Reader, w io.Writer, h VendorHandler) int {
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return writePluginErr(w, VendorProtocolV1, "unknown", NewPluginError(ErrPluginExecFailed, "failed to read stdin", ""))
	}
	if len(raw) > MaxRequestBytes {
		return writePluginErr(w, VendorProtocolV1, "unknown", NewPluginError(ErrPluginRequestTooLarge, "request exceeds 256 KiB", ""))
	}
	var env RequestEnvelope
	if err := DecodeStrictJSON(raw, MaxRequestBytes, &env); err != nil {
		return writePluginErr(w, VendorProtocolV1, "unknown", NewPluginError(ErrPluginInvalidResponse, err.Error(), ""))
	}
	if env.Protocol != VendorProtocolV1 {
		return writePluginErr(w, VendorProtocolV1, sanitizeVendorOp(env.Op), NewPluginError(ErrPluginProtocolMismatch, "unexpected protocol", ""))
	}
	switch env.Op {
	case "manifest":
		var empty struct{}
		if err := DecodeStrictJSON(env.Payload, MaxRequestBytes, &empty); err != nil {
			return writePluginErr(w, VendorProtocolV1, env.Op, NewPluginError(ErrPluginInvalidResponse, err.Error(), ""))
		}
		res, err := h.Manifest(ctx)
		if err != nil {
			return writePluginErr(w, VendorProtocolV1, env.Op, toPluginError(err, ErrPluginExecFailed))
		}
		return writePluginOK(w, VendorProtocolV1, env.Op, res)
	case "probe":
		var req VendorProbePayload
		if err := DecodeStrictJSON(env.Payload, MaxRequestBytes, &req); err != nil {
			return writePluginErr(w, VendorProtocolV1, env.Op, NewPluginError(ErrPluginInvalidResponse, err.Error(), ""))
		}
		res, err := h.Probe(ctx, req)
		if err != nil {
			return writePluginErr(w, VendorProtocolV1, env.Op, toPluginError(err, ErrPluginExecFailed))
		}
		return writePluginOK(w, VendorProtocolV1, env.Op, res)
	case "resolve_overlay":
		var req ResolveOverlayPayload
		if err := DecodeStrictJSON(env.Payload, MaxRequestBytes, &req); err != nil {
			return writePluginErr(w, VendorProtocolV1, env.Op, NewPluginError(ErrPluginInvalidResponse, err.Error(), ""))
		}
		res, err := h.ResolveOverlay(ctx, req)
		if err != nil {
			return writePluginErr(w, VendorProtocolV1, env.Op, toPluginError(err, ErrPluginExecFailed))
		}
		return writePluginOK(w, VendorProtocolV1, env.Op, res)
	case "usage":
		var req VendorUsagePayload
		if err := DecodeStrictJSON(env.Payload, MaxRequestBytes, &req); err != nil {
			return writePluginErr(w, VendorProtocolV1, env.Op, NewPluginError(ErrPluginInvalidResponse, err.Error(), ""))
		}
		res, err := h.Usage(ctx, req)
		if err != nil {
			return writePluginErr(w, VendorProtocolV1, env.Op, toPluginError(err, ErrUsageUnsupported))
		}
		return writePluginOK(w, VendorProtocolV1, env.Op, res)
	default:
		return writePluginErr(w, VendorProtocolV1, "unknown", NewPluginError(ErrPluginProtocolMismatch, "unsupported vendor op", ""))
	}
}

// ServeHarness executes one single-shot curator-harness-plugin/v1 request from
// r and writes the framed JSON response to w, returning exit code 0 or 1.
func ServeHarness(ctx context.Context, r io.Reader, w io.Writer, h HarnessHandler) int {
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return writePluginErr(w, HarnessProtocolV1, "unknown", NewPluginError(ErrPluginExecFailed, "failed to read stdin", ""))
	}
	if len(raw) > MaxRequestBytes {
		return writePluginErr(w, HarnessProtocolV1, "unknown", NewPluginError(ErrPluginRequestTooLarge, "request exceeds 256 KiB", ""))
	}
	var env RequestEnvelope
	if err := DecodeStrictJSON(raw, MaxRequestBytes, &env); err != nil {
		return writePluginErr(w, HarnessProtocolV1, "unknown", NewPluginError(ErrPluginInvalidResponse, err.Error(), ""))
	}
	if env.Protocol != HarnessProtocolV1 {
		return writePluginErr(w, HarnessProtocolV1, sanitizeHarnessOp(env.Op), NewPluginError(ErrPluginProtocolMismatch, "unexpected protocol", ""))
	}
	switch env.Op {
	case "manifest":
		var empty struct{}
		if err := DecodeStrictJSON(env.Payload, MaxRequestBytes, &empty); err != nil {
			return writePluginErr(w, HarnessProtocolV1, env.Op, NewPluginError(ErrPluginInvalidResponse, err.Error(), ""))
		}
		res, err := h.Manifest(ctx)
		if err != nil {
			return writePluginErr(w, HarnessProtocolV1, env.Op, toPluginError(err, ErrPluginExecFailed))
		}
		return writePluginOK(w, HarnessProtocolV1, env.Op, res)
	case "probe":
		var req HarnessProbePayload
		if err := DecodeStrictJSON(env.Payload, MaxRequestBytes, &req); err != nil {
			return writePluginErr(w, HarnessProtocolV1, env.Op, NewPluginError(ErrPluginInvalidResponse, err.Error(), ""))
		}
		res, err := h.Probe(ctx, req)
		if err != nil {
			return writePluginErr(w, HarnessProtocolV1, env.Op, toPluginError(err, ErrPluginExecFailed))
		}
		return writePluginOK(w, HarnessProtocolV1, env.Op, res)
	case "plan_launch":
		var req PlanLaunchPayload
		if err := DecodeStrictJSON(env.Payload, MaxRequestBytes, &req); err != nil {
			return writePluginErr(w, HarnessProtocolV1, env.Op, NewPluginError(ErrPluginInvalidResponse, err.Error(), ""))
		}
		if err := ValidatePlanLaunchPayload(&req); err != nil {
			return writePluginErr(w, HarnessProtocolV1, env.Op, toPluginError(err, ErrPluginInvalidResponse))
		}
		res, err := h.PlanLaunch(ctx, req)
		if err != nil {
			return writePluginErr(w, HarnessProtocolV1, env.Op, toPluginError(err, ErrPluginExecFailed))
		}
		return writePluginOK(w, HarnessProtocolV1, env.Op, res)
	default:
		return writePluginErr(w, HarnessProtocolV1, "unknown", NewPluginError(ErrPluginProtocolMismatch, "unsupported harness op", ""))
	}
}

// RunVendorMain is the standard main() entrypoint for vendor plugin binaries.
func RunVendorMain(h VendorHandler) {
	os.Exit(ServeVendor(context.Background(), os.Stdin, os.Stdout, h))
}

// RunHarnessMain is the standard main() entrypoint for harness plugin binaries.
func RunHarnessMain(h HarnessHandler) {
	os.Exit(ServeHarness(context.Background(), os.Stdin, os.Stdout, h))
}

func sanitizeVendorOp(op string) string {
	switch op {
	case "manifest", "probe", "resolve_overlay", "usage":
		return op
	default:
		return "unknown"
	}
}

func sanitizeHarnessOp(op string) string {
	switch op {
	case "manifest", "probe", "plan_launch":
		return op
	default:
		return "unknown"
	}
}

func toPluginError(err error, fallbackCode string) *PluginError {
	var pe *PluginError
	if errors.As(err, &pe) && pe != nil && pe.Code != "" {
		return NewPluginError(pe.Code, pe.Message, pe.Hint)
	}
	return NewPluginError(fallbackCode, err.Error(), "")
}

func writePluginOK(w io.Writer, protocol, op string, result any) int {
	resBytes, err := EncodeBoundedJSON(result, MaxResponseBytes)
	if err != nil {
		return writePluginErr(w, protocol, op, NewPluginError(ErrPluginResponseTooLarge, err.Error(), ""))
	}
	env := ResponseEnvelope{
		Protocol: protocol,
		Op:       op,
		OK:       true,
		Result:   json.RawMessage(resBytes),
	}
	frame, err := EncodeBoundedJSONLine(env, MaxResponseBytes)
	if err != nil {
		return writePluginErr(w, protocol, op, NewPluginError(ErrPluginResponseTooLarge, err.Error(), ""))
	}
	_, _ = w.Write(frame)
	return 0
}

func writePluginErr(w io.Writer, protocol, op string, pe *PluginError) int {
	env := ResponseEnvelope{
		Protocol: protocol,
		Op:       op,
		OK:       false,
		Error:    pe,
	}
	frame, err := EncodeBoundedJSONLine(env, MaxResponseBytes)
	if err != nil {
		_, _ = io.WriteString(w, `{"protocol":"`+protocol+`","op":"unknown","ok":false,"error":{"code":"plugin_response_too_large","message":"error frame overflow"}}`+"\n")
		return 1
	}
	_, _ = w.Write(frame)
	return 1
}
