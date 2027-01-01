package sessiondriver

import "strings"

// CompactionAction is the closed set of host-executable context compaction
// actions produced by trusted Curator Runtime qualification (ADR-010 Layer 1).
// External plugins never supply command strings, RPC methods, or submit sequences.
type CompactionAction string

const (
	CompactionUnsupported   CompactionAction = "unsupported"
	CompactionNativeSlash   CompactionAction = "native_slash"
	CompactionSessionRotate CompactionAction = "session_rotate"

	// CompactionUnsupportedReason is the closed fail-closed reason emitted
	// whenever qualification fails any gate.
	CompactionUnsupportedReason = "compaction_unsupported"
)

// Valid reports whether a is one of the closed CompactionAction values.
func (a CompactionAction) Valid() bool {
	switch a {
	case CompactionUnsupported, CompactionNativeSlash, CompactionSessionRotate:
		return true
	default:
		return false
	}
}

// CompactionQualificationInput carries the trusted runtime tuple used to
// qualify context compaction (ADR-010 Layer 1).
// An external plugin's advertised capability token alone grants ZERO execution
// authority: every gate below must hold simultaneously.
type CompactionQualificationInput struct {
	Harness                     string
	VerifiedRelease             string
	Mode                        string // "interactive" | "headless"
	Backend                     string // "native" | "tmux" | "acp" | ""
	InteractiveDelivery         string // "" | "auto" | "wait_only"
	ApprovedAdapterID           string // Operator-approved adapter template ID (never raw slash text)
	ManagedHeadlessRunner       bool   // True only for managed runners supporting one-shot --resume new outside prompt payload
	ExternalPlugin              bool   // True for curator-harness-plugin/v1 harnesses (strictly interactive-only in v1)
	PluginAdvertisesNativeSlash bool   // True only if validated external manifest advertised context_compaction.native_slash.v1
}

// CompactionDescriptor is the pure, non-executable qualification verdict
// produced by trusted runtime code.
type CompactionDescriptor struct {
	Action          CompactionAction `json:"action"`
	AdapterID       string           `json:"adapter_id,omitempty"`
	VerifiedRelease string           `json:"verified_release,omitempty"`
	Reason          string           `json:"reason,omitempty"`
}

func unsupportedCompaction() CompactionDescriptor {
	return CompactionDescriptor{
		Action: CompactionUnsupported,
		Reason: CompactionUnsupportedReason,
	}
}

func validCompactionHarnessID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ValidCompactionAdapterID enforces a closed safe identifier grammar
// (`^[a-z][a-z0-9._-]{0,63}$`) so raw slash commands, whitespace, or shell
// metacharacters can never enter adapter_id.
func ValidCompactionAdapterID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ValidCompactionRelease enforces a closed release-identifier grammar
// (`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`, no "..", not "schematic") that accepts
// built-in and vendor release identifiers while excluding raw slash commands
// (e.g. "/compact"), leading flags, whitespace, and shell metacharacters.
func ValidCompactionRelease(s string) bool {
	if len(s) == 0 || len(s) > 64 || strings.EqualFold(s, "schematic") || strings.Contains(s, "..") {
		return false
	}
	c0 := s[0]
	if !((c0 >= '0' && c0 <= '9') || (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '_' || c == '+' || c == '-') {
			return false
		}
	}
	return true
}

// QualifyCompaction maps the trusted runtime tuple
// (harness, verified_release, mode, backend, approved_adapter_id) to a closed
// CompactionAction (`native_slash | session_rotate | unsupported`).
// All unrecognized, partial, schematic, or unsafe combinations fail closed.
func QualifyCompaction(in CompactionQualificationInput) CompactionDescriptor {
	if !validCompactionHarnessID(in.Harness) ||
		!ValidCompactionRelease(in.VerifiedRelease) ||
		!ValidCompactionAdapterID(in.ApprovedAdapterID) {
		return unsupportedCompaction()
	}

	switch in.Mode {
	case "interactive":
		if in.Backend != "native" {
			return unsupportedCompaction()
		}
		if in.InteractiveDelivery != "" && in.InteractiveDelivery != "auto" {
			return unsupportedCompaction()
		}
		if in.ExternalPlugin && !in.PluginAdvertisesNativeSlash {
			return unsupportedCompaction()
		}
		return CompactionDescriptor{
			Action:          CompactionNativeSlash,
			AdapterID:       in.ApprovedAdapterID,
			VerifiedRelease: in.VerifiedRelease,
		}
	case "headless":
		if in.ExternalPlugin || in.Backend != "" || in.InteractiveDelivery != "" || !in.ManagedHeadlessRunner {
			return unsupportedCompaction()
		}
		return CompactionDescriptor{
			Action:          CompactionSessionRotate,
			AdapterID:       in.ApprovedAdapterID,
			VerifiedRelease: in.VerifiedRelease,
		}
	default:
		return unsupportedCompaction()
	}
}
