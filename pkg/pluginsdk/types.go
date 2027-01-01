// Package pluginsdk provides the public, zero-dependency Go SDK for authoring
// and testing out-of-tree Curator external vendor plugins
// (curator-vendor-plugin/v1, SPEC-004) and external harness plugins
// (curator-harness-plugin/v1, SPEC-005).
package pluginsdk

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// VendorProtocolV1 is the wire protocol identifier for external vendor plugins.
	VendorProtocolV1 = "curator-vendor-plugin/v1"
	// HarnessProtocolV1 is the wire protocol identifier for external harness plugins.
	HarnessProtocolV1 = "curator-harness-plugin/v1"
	// ACPProtocolV1 is the declarative structured adapter descriptor protocol.
	ACPProtocolV1 = "acp/v1"

	// MaxRequestBytes bounds every stdin JSON request frame (256 KiB).
	MaxRequestBytes = 256 * 1024
	// MaxResponseBytes bounds every stdout JSON response frame (1 MiB).
	MaxResponseBytes = 1024 * 1024
	// MaxStderrBytes bounds plugin stderr diagnostic capture (64 KiB).
	MaxStderrBytes = 64 * 1024
	// MaxOverlayBytes bounds a serialized ResolveOverlayResult (32 KiB) so Q4
	// plan_launch requests always remain safely within MaxRequestBytes.
	MaxOverlayBytes = 32 * 1024
	// MaxConfigBytes bounds non-secret plugin config objects (8 KiB).
	MaxConfigBytes = 8 * 1024
	// MaxJSONDepth bounds JSON nesting depth in strict codec decoding.
	MaxJSONDepth = 32
	// MaxJSONTokens bounds total JSON tokens in strict codec decoding.
	MaxJSONTokens = 16384
)

// Closed protocol refusal error codes (SPEC-004 §4 and SPEC-005 §4).
const (
	ErrPluginDisabled           = "plugin_disabled"
	ErrPluginPathUntrusted      = "plugin_path_untrusted"
	ErrPluginSymlinkRejected    = "plugin_symlink_rejected"
	ErrPluginPermissionsUntrust = "plugin_permissions_untrusted"
	ErrPluginHardlinkRejected   = "plugin_hardlink_rejected"
	ErrPluginBinaryTooLarge     = "plugin_binary_too_large"
	ErrPluginHashMismatch       = "plugin_hash_mismatch"
	ErrPluginTimeout            = "plugin_timeout"
	ErrPluginRequestTooLarge    = "plugin_request_too_large"
	ErrPluginResponseTooLarge   = "plugin_response_too_large"
	ErrPluginStderrTooLarge     = "plugin_stderr_too_large"
	ErrPluginProtocolMismatch   = "plugin_protocol_mismatch"
	ErrPluginInvalidResponse    = "plugin_invalid_response"
	ErrPluginExecFailed         = "plugin_exec_failed"
	ErrUnknownModel             = "unknown_model"
	ErrIncompatibleHarness      = "incompatible_harness"
	ErrUnauthorizedAuthEnv      = "unauthorized_auth_env"
	ErrMissingAuthEnv           = "missing_auth_env"
	ErrEffortInvalid            = "effort_invalid"
	ErrUsageUnsupported         = "usage_unsupported"
	ErrUnknownHarness           = "unknown_harness"
	ErrIncompatibleVendor       = "incompatible_vendor"
	ErrAmbiguousVendorModel     = "ambiguous_vendor_model"
	ErrUnboundVendor            = "unbound_vendor"
	ErrUnsupportedMode          = "unsupported_mode"
	ErrPermissionEscalation     = "permission_escalation_refused"
	ErrLaunchBinaryUntrusted    = "launch_binary_untrusted"
)

// Supported wire protocol family identifiers.
const (
	WireOpenAIResponses   = "openai_responses"
	WireOpenAIChat        = "openai_chat"
	WireAnthropicMessages = "anthropic_messages"
	WireGoogleGenAI       = "google_genai"
	WireCustom            = "custom"
)

// Effort support levels for external vendor model declarations.
const (
	EffortSupportNone     = "none"
	EffortSupportOptional = "optional"
	EffortSupportRequired = "required"
)

// Effort transport modes for external harness declarations.
const (
	EffortTransportNone = "none"
	EffortTransportFlag = "flag"
	EffortTransportEnv  = "env"
)

// Probe health statuses.
const (
	ProbeReady       = "ready"
	ProbeDegraded    = "degraded"
	ProbeUnavailable = "unavailable"
)

// Reserved harness capability tokens admitted by the existing capabilities
// string grammar (`^[a-z][a-z0-9_.-]{0,63}$`, ADR-010).
// Advertising a capability token alone grants ZERO execution authority; trusted
// runtime qualification independently maps (harness, verified_release, mode,
// backend, approved_adapter_id) to a closed compaction action.
const (
	CapabilityContextCompactionNativeSlashV1 = "context_compaction.native_slash.v1"
)

// HasCapability reports whether caps contains exact capability token.
func HasCapability(caps []string, token string) bool {
	if token == "" {
		return false
	}
	for _, c := range caps {
		if c == token {
			return true
		}
	}
	return false
}

// PluginError is a structured protocol refusal returned by plugin handlers or runners.
type PluginError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty" schema:"nonempty"`
}

func (e *PluginError) Error() string {
	if e == nil {
		return ""
	}
	if e.Hint != "" {
		return fmt.Sprintf("%s: %s (%s)", e.Code, e.Message, e.Hint)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// NewPluginError constructs a sanitized PluginError.
func NewPluginError(code, msg, hint string) *PluginError {
	return &PluginError{
		Code:    strings.TrimSpace(code),
		Message: SanitizeDiagnostic(msg, 512),
		Hint:    SanitizeDiagnostic(hint, 256),
	}
}

// RequestEnvelope is the top-level stdio JSON request envelope.
type RequestEnvelope struct {
	Protocol string          `json:"protocol"`
	Op       string          `json:"op"`
	Payload  json.RawMessage `json:"payload"`
}

// ResponseEnvelope is the top-level stdio JSON response envelope.
type ResponseEnvelope struct {
	Protocol string          `json:"protocol"`
	Op       string          `json:"op"`
	OK       bool            `json:"ok"`
	Result   json.RawMessage `json:"result,omitempty"`
	Error    *PluginError    `json:"error,omitempty"`
}

// EndpointSpec describes a validated upstream endpoint for vendor overlays.
type EndpointSpec struct {
	ProviderID string            `json:"provider_id"`
	BaseURL    string            `json:"base_url"`
	Headers    map[string]string `json:"headers,omitempty"`
}

// VendorModelSpec describes one model served by an external vendor plugin.
type VendorModelSpec struct {
	ID                  string   `json:"id"`
	DisplayName         string   `json:"display_name,omitempty" schema:"nonempty"`
	AliasOf             string   `json:"alias_of,omitempty" schema:"nonempty"`
	WireProtocol        string   `json:"wire_protocol"`
	ContextWindow       int      `json:"context_window,omitempty"`
	EffortSupport       string   `json:"effort_support"`
	EffortVocabulary    []string `json:"effort_vocabulary,omitempty"`
	CompatibleHarnesses []string `json:"compatible_harnesses,omitempty"`
	Tiers               []string `json:"tiers,omitempty"`
}

// VendorManifestResult is the response payload for vendor op "manifest".
type VendorManifestResult struct {
	ID                  string            `json:"id"`
	DisplayName         string            `json:"display_name"`
	Version             string            `json:"version"`
	WireProtocols       []string          `json:"wire_protocols"`
	CompatibleHarnesses []string          `json:"compatible_harnesses"`
	AuthEnvVars         []string          `json:"auth_env_vars,omitempty"`
	DefaultModel        string            `json:"default_model,omitempty" schema:"nonempty"`
	Models              []VendorModelSpec `json:"models"`
	SupportsUsage       bool              `json:"supports_usage"`
}

// VendorProbePayload is the request payload for vendor op "probe".
type VendorProbePayload struct {
	Config      map[string]any  `json:"config,omitempty"`
	AuthPresent map[string]bool `json:"auth_present"`
}

// VendorProbeResult is the response payload for vendor op "probe".
type VendorProbeResult struct {
	Available      bool     `json:"available"`
	Status         string   `json:"status"`
	MissingAuthEnv []string `json:"missing_auth_env,omitempty"`
	Detail         string   `json:"detail,omitempty"`
}

// ResolveOverlayPayload is the request payload for vendor op "resolve_overlay".
type ResolveOverlayPayload struct {
	Harness        string          `json:"harness"`
	Model          string          `json:"model"`
	Effort         string          `json:"effort,omitempty" schema:"nonempty"`
	Config         map[string]any  `json:"config,omitempty"`
	AuthPresent    map[string]bool `json:"auth_present"`
	AllowedAuthEnv []string        `json:"allowed_auth_env"`
}

// ResolveOverlayResult is the response payload for vendor op "resolve_overlay".
type ResolveOverlayResult struct {
	VendorID          string            `json:"vendor_id"`
	Harness           string            `json:"harness"`
	Model             string            `json:"model"`
	ModelWireID       string            `json:"model_wire_id"`
	WireProtocol      string            `json:"wire_protocol"`
	Endpoint          *EndpointSpec     `json:"endpoint,omitempty"`
	Env               map[string]string `json:"env,omitempty"`
	EnvUnset          []string          `json:"env_unset,omitempty"`
	CredentialEnvRefs map[string]string `json:"credential_env_refs,omitempty"`
	ExtraArgs         []string          `json:"extra_args,omitempty"`
}

// VendorUsagePayload is the request payload for vendor op "usage".
type VendorUsagePayload struct {
	Config      map[string]any  `json:"config,omitempty"`
	AuthPresent map[string]bool `json:"auth_present"`
}

// VendorUsageResult is the response payload for vendor op "usage".
type VendorUsageResult struct {
	Supported         bool     `json:"supported"`
	Summary           string   `json:"summary,omitempty"`
	RemainingFraction *float64 `json:"remaining_fraction,omitempty"`
	ResetAt           string   `json:"reset_at,omitempty"`
}

// StructuredAdapter is the validated acp/v1 descriptor advertised by harness plugins.
type StructuredAdapter struct {
	Protocol     string   `json:"protocol"`
	Argv         []string `json:"argv"`
	Capabilities []string `json:"capabilities"`
}

// ResumeSpec expresses canonical resolved interactive session resume intent.
type ResumeSpec struct {
	Mode      string `json:"mode"` // "none", "last", or "id"
	SessionID string `json:"session_id,omitempty" schema:"nonempty"`
}

// VendorDescriptor carries non-secret vendor routing metadata into harness plan_launch.
type VendorDescriptor struct {
	VendorID           string            `json:"vendor_id"`
	Origin             string            `json:"origin"` // "builtin" or "plugin"
	WireProtocol       string            `json:"wire_protocol"`
	ModelWireID        string            `json:"model_wire_id"`
	Endpoint           *EndpointSpec     `json:"endpoint,omitempty"`
	Env                map[string]string `json:"env,omitempty"`
	EnvUnset           []string          `json:"env_unset,omitempty"`
	CredentialEnvNames []string          `json:"credential_env_names,omitempty"`
	ExtraArgs          []string          `json:"extra_args,omitempty"`
}

// HarnessManifestResult is the response payload for harness op "manifest".
type HarnessManifestResult struct {
	ID                       string             `json:"id"`
	DisplayName              string             `json:"display_name"`
	Version                  string             `json:"version"`
	SupportedWireProtocols   []string           `json:"supported_wire_protocols"`
	SupportedModes           []string           `json:"supported_modes"`
	EffortTransport          string             `json:"effort_transport"`
	Capabilities             []string           `json:"capabilities"`
	AllowedCredentialTargets []string           `json:"allowed_credential_targets,omitempty"`
	StructuredAdapter        *StructuredAdapter `json:"structured_adapter,omitempty"`
}

// HarnessProbePayload is the request payload for harness op "probe".
type HarnessProbePayload struct {
	Config map[string]any `json:"config,omitempty"`
}

// HarnessProbeResult is the response payload for harness op "probe".
type HarnessProbeResult struct {
	Available       bool   `json:"available"`
	Status          string `json:"status"`
	Binary          string `json:"binary,omitempty" schema:"nonempty"`
	DetectedVersion string `json:"detected_version,omitempty" schema:"nonempty"`
	Detail          string `json:"detail,omitempty"`
}

// PlanLaunchPayload is the request payload for harness op "plan_launch".
type PlanLaunchPayload struct {
	Harness          string           `json:"harness"`
	Mode             string           `json:"mode"`
	Model            string           `json:"model"`
	Effort           string           `json:"effort,omitempty" schema:"nonempty"`
	Permissions      string           `json:"permissions"`
	WorkDir          string           `json:"work_dir,omitempty" schema:"nonempty"`
	Resume           ResumeSpec       `json:"resume"`
	ExtraArgs        []string         `json:"extra_args,omitempty"`
	Config           map[string]any   `json:"config,omitempty"`
	VendorDescriptor VendorDescriptor `json:"vendor_descriptor"`
}

// PlanLaunchResult is the response payload for harness op "plan_launch".
type PlanLaunchResult struct {
	Harness            string             `json:"harness"`
	Binary             string             `json:"binary"`
	Argv               []string           `json:"argv"`
	Env                map[string]string  `json:"env,omitempty"`
	EnvUnset           []string           `json:"env_unset,omitempty"`
	CredentialEnvNames []string           `json:"credential_env_names,omitempty"`
	Model              string             `json:"model"`
	PermissionMode     string             `json:"permission_mode"`
	StructuredAdapter  *StructuredAdapter `json:"structured_adapter,omitempty"`
}

// CredentialBinding is the closed wire DTO carrying authorized credential names
// (never secret values) across the runtime-provider/v1 compile boundary.
type CredentialBinding struct {
	VendorID     string `json:"vendor_id"`
	VendorOrigin string `json:"vendor_origin"` // "builtin" or "plugin"
	SourceEnv    string `json:"source_env"`
	TargetEnv    string `json:"target_env"`
}

// ValidVendorErrorCode reports whether code is in the closed SPEC-004 enum.
func ValidVendorErrorCode(code string) bool {
	switch code {
	case ErrPluginDisabled, ErrPluginPathUntrusted, ErrPluginSymlinkRejected,
		ErrPluginPermissionsUntrust, ErrPluginHardlinkRejected, ErrPluginBinaryTooLarge,
		ErrPluginHashMismatch, ErrPluginTimeout, ErrPluginRequestTooLarge,
		ErrPluginResponseTooLarge, ErrPluginStderrTooLarge, ErrPluginProtocolMismatch,
		ErrPluginInvalidResponse, ErrPluginExecFailed, ErrUnknownModel,
		ErrIncompatibleHarness, ErrUnauthorizedAuthEnv, ErrMissingAuthEnv,
		ErrEffortInvalid, ErrUsageUnsupported:
		return true
	default:
		return false
	}
}

// ValidHarnessErrorCode reports whether code is in the closed SPEC-005 enum.
func ValidHarnessErrorCode(code string) bool {
	switch code {
	case ErrPluginDisabled, ErrPluginPathUntrusted, ErrPluginSymlinkRejected,
		ErrPluginPermissionsUntrust, ErrPluginHardlinkRejected, ErrPluginBinaryTooLarge,
		ErrPluginHashMismatch, ErrPluginTimeout, ErrPluginRequestTooLarge,
		ErrPluginResponseTooLarge, ErrPluginStderrTooLarge, ErrPluginProtocolMismatch,
		ErrPluginInvalidResponse, ErrPluginExecFailed, ErrUnauthorizedAuthEnv,
		ErrMissingAuthEnv, ErrEffortInvalid, ErrUnknownHarness, ErrIncompatibleVendor,
		ErrAmbiguousVendorModel, ErrUnboundVendor, ErrUnsupportedMode,
		ErrPermissionEscalation, ErrLaunchBinaryUntrusted:
		return true
	default:
		return false
	}
}
