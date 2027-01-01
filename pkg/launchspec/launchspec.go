// Package launchspec defines the declarative LaunchSpec (launch.json) and
// RuntimeSnapshot (runtime.json) contracts for Curator seats.
//
// A Seat separates one concrete launch instance (model, effort, permissions,
// cwd, resume policy, supervisor, backend, tags) from its static Environment
// (profile, skills, MCP). LaunchSpec NEVER stores raw shell command strings;
// it compiles at launch time through pkg/interactiverun into current CLI flags
// and isolated environment variables.
package launchspec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/interactiverun"
	"github.com/relux-works/curator-runtime-go/pkg/sessiondriver"
)

const (
	// CurrentVersion is the closed schema identifier for launch.json.
	CurrentVersion = "launch-spec/v1"
	// CurrentRuntimeVersion is the closed schema identifier for runtime.json.
	CurrentRuntimeVersion = "seat-runtime/v1"

	// ResumeLast resumes the recorded runtime conversation ID if present,
	// falling back to harness --continue / resume --last.
	ResumeLast = "last"
	// ResumeContinue is an accepted alias for ResumeLast.
	ResumeContinue = "continue"
	// ResumeNew starts a fresh session without continuing or resuming.
	ResumeNew = "new"

	// BackendNative is the first-class default interactive Sanctuary backend.
	BackendNative = "native"
	// BackendTmux selects the tmux interactive backend explicitly.
	BackendTmux = "tmux"

	// InteractiveDeliveryAuto lets the session host auto-select interactive notice delivery.
	InteractiveDeliveryAuto = "auto"
	// InteractiveDeliveryWaitOnly delivers interactive notices strictly via Tier-1 wait polling.
	InteractiveDeliveryWaitOnly = "wait_only"

	// SpecFilename is the canonical declarative launch file inside a seat dir.
	SpecFilename = "launch.json"
	// RuntimeFilename is the canonical runtime snapshot inside a seat dir.
	RuntimeFilename = "runtime.json"
)

var (
	// ErrInvalidSpec reports a malformed or policy-violating LaunchSpec.
	ErrInvalidSpec = errors.New("launchspec: invalid launch specification")
	// ErrInvalidSeat reports a missing or unsafe seat identifier.
	ErrInvalidSeat = errors.New("launchspec: invalid seat identifier")
	// ErrInvalidRuntime reports a malformed RuntimeSnapshot.
	ErrInvalidRuntime = errors.New("launchspec: invalid runtime snapshot")
)

var (
	validSeatPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validSlotPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

const (
	// ModeInteractive attaches the seat to an interactive backend (default when omitted).
	ModeInteractive = "interactive"
	// ModeHeadless runs the seat in headless mode.
	ModeHeadless = "headless"

	// MaxAttachments bounds the number of declared attachment slots on one seat.
	MaxAttachments = 16
	// MaxAttachmentParams bounds the number of param keys per attachment.
	MaxAttachmentParams = 16
	// MaxAttachmentParamValueBytes bounds each param string value length.
	MaxAttachmentParamValueBytes = 512

	// CompactionPolicyManual restricts compaction to explicit operator/host invocation (default).
	CompactionPolicyManual = "manual"
	// CompactionPolicyAfterGoal permits atomic post-goal compaction on qualified headless runners.
	CompactionPolicyAfterGoal = "after_goal"

	// MaxSpecBytes bounds a serialized LaunchSpec JSON document (shared 256 KiB budget across Go and Rust).
	MaxSpecBytes     = 256 * 1024
	maxSpecJSONDepth = 64
)

// CompactionSpec carries optional host-only context compaction policy and
// runtime qualification metadata on LaunchSpec (ADR-010).
// Runtime launch compilation validates and ignores this field without altering
// argv, env, banners, or the frozen LaunchCompileResult envelope.
type CompactionSpec struct {
	present         bool
	Policy          string `json:"policy,omitempty"`
	Action          string `json:"action,omitempty"`
	AdapterID       string `json:"adapter_id,omitempty"`
	VerifiedRelease string `json:"verified_release,omitempty"`
}

// IsZero reports whether CompactionSpec was neither decoded from JSON nor populated in Go.
func (c CompactionSpec) IsZero() bool {
	return !c.present && c.Policy == "" && c.Action == "" && c.AdapterID == "" && c.VerifiedRelease == ""
}

// UnmarshalJSON enforces a closed, duplicate-free, non-null JSON object for
// host-only compaction metadata. Size is governed by the shared enclosing
// MaxSpecBytes (256 KiB) document budget plus per-field semantic bounds (<=64 B),
// so formatting whitespace never diverges between Go and Rust readers.
func (c *CompactionSpec) UnmarshalJSON(data []byte) error {
	if len(data) > MaxSpecBytes {
		return fmt.Errorf("%w: compaction metadata exceeds %d bytes", ErrInvalidSpec, MaxSpecBytes)
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: invalid UTF-8 in compaction metadata", ErrInvalidSpec)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: invalid compaction JSON: %v", ErrInvalidSpec, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return fmt.Errorf("%w: compaction must be a JSON object", ErrInvalidSpec)
	}
	var out CompactionSpec
	seen := make(map[string]struct{}, 4)
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: invalid compaction field key: %v", ErrInvalidSpec, err)
		}
		key, ok := kt.(string)
		if !ok {
			return fmt.Errorf("%w: compaction key must be a string", ErrInvalidSpec)
		}
		lower := strings.ToLower(key)
		if _, dup := seen[lower]; dup {
			return fmt.Errorf("%w: duplicate compaction field %q", ErrInvalidSpec, key)
		}
		seen[lower] = struct{}{}
		vt, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: invalid compaction field %q value: %v", ErrInvalidSpec, key, err)
		}
		val, ok := vt.(string)
		if !ok || val == "" || len(val) > 64 {
			return fmt.Errorf("%w: compaction field %q must be a 1..=64 byte string", ErrInvalidSpec, key)
		}
		switch key {
		case "policy":
			out.Policy = val
		case "action":
			out.Action = val
		case "adapter_id":
			out.AdapterID = val
		case "verified_release":
			out.VerifiedRelease = val
		default:
			return fmt.Errorf("%w: unknown compaction field %q", ErrInvalidSpec, key)
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: unterminated compaction object: %v", ErrInvalidSpec, err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return fmt.Errorf("%w: expected end of compaction object", ErrInvalidSpec)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%w: trailing tokens after compaction object", ErrInvalidSpec)
	}
	out.present = true
	*c = out
	return nil
}

func validateCompaction(c CompactionSpec, mode, backend, interactiveDelivery string) error {
	if c.IsZero() {
		return nil
	}
	if c.Policy != "" && c.Policy != CompactionPolicyManual && c.Policy != CompactionPolicyAfterGoal {
		return fmt.Errorf("%w: invalid compaction policy %q (want %s or %s)", ErrInvalidSpec, c.Policy, CompactionPolicyManual, CompactionPolicyAfterGoal)
	}
	switch c.Action {
	case "", string(sessiondriver.CompactionUnsupported):
		if c.AdapterID != "" || c.VerifiedRelease != "" {
			return fmt.Errorf("%w: compaction adapter_id and verified_release require a qualified action", ErrInvalidSpec)
		}
	case string(sessiondriver.CompactionNativeSlash):
		if !sessiondriver.ValidCompactionAdapterID(c.AdapterID) {
			return fmt.Errorf("%w: invalid compaction adapter_id %q", ErrInvalidSpec, c.AdapterID)
		}
		if !sessiondriver.ValidCompactionRelease(c.VerifiedRelease) {
			return fmt.Errorf("%w: invalid compaction verified_release %q", ErrInvalidSpec, c.VerifiedRelease)
		}
		if mode == ModeHeadless {
			return fmt.Errorf("%w: compaction action native_slash requires interactive mode", ErrInvalidSpec)
		}
		if backend != "" && backend != BackendNative {
			return fmt.Errorf("%w: compaction action native_slash requires native backend", ErrInvalidSpec)
		}
		if interactiveDelivery == InteractiveDeliveryWaitOnly {
			return fmt.Errorf("%w: compaction action native_slash is forbidden under wait_only delivery", ErrInvalidSpec)
		}
	case string(sessiondriver.CompactionSessionRotate):
		if !sessiondriver.ValidCompactionAdapterID(c.AdapterID) {
			return fmt.Errorf("%w: invalid compaction adapter_id %q", ErrInvalidSpec, c.AdapterID)
		}
		if !sessiondriver.ValidCompactionRelease(c.VerifiedRelease) {
			return fmt.Errorf("%w: invalid compaction verified_release %q", ErrInvalidSpec, c.VerifiedRelease)
		}
		if mode != ModeHeadless {
			return fmt.Errorf("%w: compaction action session_rotate requires headless mode", ErrInvalidSpec)
		}
		if interactiveDelivery != "" {
			return fmt.Errorf("%w: compaction action session_rotate forbids interactive_delivery", ErrInvalidSpec)
		}
	default:
		return fmt.Errorf("%w: invalid compaction action %q", ErrInvalidSpec, c.Action)
	}
	return nil
}

// AttachmentSpec declares one abstract purpose slot required or desired by a seat
// under attachment-provider/v1. Product names MUST NOT be hardcoded here.
type AttachmentSpec struct {
	Slot     string            `json:"slot"`
	Required bool              `json:"required,omitempty"`
	Params   map[string]string `json:"params,omitempty"`
}

// LaunchSpec is the declarative configuration persisted at seats/<name>/launch.json.
// Raw shell command strings are intentionally excluded from this schema.
type LaunchSpec struct {
	Version             string           `json:"version"`
	Seat                string           `json:"seat"`
	Environment         string           `json:"environment,omitempty"`
	Harness             string           `json:"harness"`
	Model               string           `json:"model,omitempty"`
	Effort              string           `json:"effort,omitempty"`
	Permissions         string           `json:"permissions,omitempty"`
	Cwd                 string           `json:"cwd,omitempty"`
	Workspaces          []string         `json:"workspaces,omitempty"`
	Resume              string           `json:"resume,omitempty"`
	Supervisor          string           `json:"supervisor,omitempty"`
	Backend             string           `json:"backend,omitempty"`
	Tags                []string         `json:"tags,omitempty"`
	Mode                string           `json:"mode,omitempty"`
	ExtraArgs           []string         `json:"extra_args,omitempty"`
	Attachments         []AttachmentSpec `json:"attachments,omitempty"`
	InteractiveDelivery string           `json:"interactive_delivery,omitempty"`
	Compaction          CompactionSpec   `json:"compaction,omitzero"`
}

// RuntimeSnapshot records the mutable runtime state of a seat at seats/<name>/runtime.json.
type RuntimeSnapshot struct {
	Version            string `json:"version"`
	Seat               string `json:"seat"`
	LastConversationID string `json:"last_conversation_id,omitempty"`
	ProfileRev         string `json:"profile_rev,omitempty"`
	StartedAt          string `json:"started_at,omitempty"`
	ExitStatus         *int   `json:"exit_status,omitempty"`
}

// Overrides carries explicit CLI override fields merged onto a base LaunchSpec.
type Overrides struct {
	Environment *string
	Harness     *string
	Model       *string
	Effort      *string
	Permissions *string
	Cwd         *string
	Workspaces  []string
	SetWorksp   bool
	Resume      *string
	Supervisor  *string
	Backend     *string
	Tags        []string
	SetTags     bool
}

// CompileOptions supplies runtime context when compiling a LaunchSpec into a
// concrete interactiverun.Result.
type CompileOptions struct {
	Home                string
	FallbackCwd         string
	Context             *agentic.CuratorContext
	Env                 []string
	NativeArgs          []string
	ToolRelease         string
	Registry            *agentic.Registry
	PermissionsPolicy   *agentic.PermissionsPolicy
	ExternalVendorModel *interactiverun.ExternalVendorModel
	ExternalProvider    *agentic.ExternalProviderOverlay
}

// ValidateSeatName rejects empty, oversized, or path-traversing seat names.
func ValidateSeatName(seat string) error {
	s := strings.TrimSpace(seat)
	if s == "" || s == "." || s == ".." || strings.Contains(s, "..") || !validSeatPattern.MatchString(s) {
		return fmt.Errorf("%w: %q", ErrInvalidSeat, seat)
	}
	return nil
}

// Normalize canonicalizes whitespace, defaults Version, and normalizes Harness.
func (s LaunchSpec) Normalize() LaunchSpec {
	out := s
	out.Version = strings.TrimSpace(out.Version)
	if out.Version == "" {
		out.Version = CurrentVersion
	}
	out.Seat = strings.TrimSpace(out.Seat)
	out.Environment = strings.TrimSpace(out.Environment)
	out.Harness = agentic.CanonicalCuratorHarnessID(strings.TrimSpace(out.Harness))
	out.Model = strings.TrimSpace(out.Model)
	out.Effort = strings.TrimSpace(out.Effort)
	out.Permissions = strings.ToLower(strings.TrimSpace(out.Permissions))
	out.Cwd = strings.TrimSpace(out.Cwd)
	out.Resume = strings.TrimSpace(out.Resume)
	out.Supervisor = strings.TrimSpace(out.Supervisor)
	out.Backend = strings.ToLower(strings.TrimSpace(out.Backend))
	out.Mode = strings.ToLower(strings.TrimSpace(out.Mode))
	if len(out.Workspaces) > 0 {
		ws := make([]string, 0, len(out.Workspaces))
		for _, w := range out.Workspaces {
			if t := strings.TrimSpace(w); t != "" {
				ws = append(ws, t)
			}
		}
		out.Workspaces = ws
	}
	if len(out.Tags) > 0 {
		tags := make([]string, 0, len(out.Tags))
		for _, t := range out.Tags {
			if c := strings.TrimSpace(t); c != "" && !slices.Contains(tags, c) {
				tags = append(tags, c)
			}
		}
		out.Tags = tags
	}
	return out
}

// EffectiveBackend returns the interactive Sanctuary backend for this seat,
// defaulting to BackendNative when omitted.
func (s LaunchSpec) EffectiveBackend() string {
	b := strings.ToLower(strings.TrimSpace(s.Backend))
	if b == "" {
		return BackendNative
	}
	return b
}

// EffectivePermissions returns the normalized permission posture ("native" or "yolo").
func (s LaunchSpec) EffectivePermissions() string {
	p := strings.ToLower(strings.TrimSpace(s.Permissions))
	if p == "" {
		return string(agentic.PermissionModeNative)
	}
	return p
}

// HasTag reports whether the seat carries tag (case-insensitive).
func (s LaunchSpec) HasTag(tag string) bool {
	want := strings.TrimSpace(tag)
	if want == "" {
		return false
	}
	for _, t := range s.Tags {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

// ValidateCommon enforces all closed LaunchSpec contract invariants shared by
// both built-in harnesses and registered external harness plugins.
func (s LaunchSpec) ValidateCommon() error {
	n := s.Normalize()
	if n.Version != CurrentVersion {
		return fmt.Errorf("%w: unsupported version %q (want %q)", ErrInvalidSpec, n.Version, CurrentVersion)
	}
	if err := ValidateSeatName(n.Seat); err != nil {
		return err
	}
	if n.Harness == "" {
		return fmt.Errorf("%w: harness is required", ErrInvalidSpec)
	}
	if n.Permissions != "" {
		if _, err := agentic.PermissionMode(n.Permissions).Resolve(); err != nil {
			return fmt.Errorf("%w: invalid permissions %q (want native or yolo)", ErrInvalidSpec, n.Permissions)
		}
	}
	if n.Backend != "" && n.Backend != BackendNative && n.Backend != BackendTmux {
		return fmt.Errorf("%w: invalid backend %q (want %s or %s)", ErrInvalidSpec, n.Backend, BackendNative, BackendTmux)
	}
	if strings.TrimSpace(s.Mode) != s.Mode || (s.Mode != "" && s.Mode != ModeInteractive && s.Mode != ModeHeadless) {
		return fmt.Errorf("%w: invalid mode %q (want %s or %s)", ErrInvalidSpec, s.Mode, ModeInteractive, ModeHeadless)
	}
	if s.InteractiveDelivery != "" && s.InteractiveDelivery != InteractiveDeliveryAuto && s.InteractiveDelivery != InteractiveDeliveryWaitOnly {
		return fmt.Errorf("%w: invalid interactive_delivery %q (want %s or %s)", ErrInvalidSpec, s.InteractiveDelivery, InteractiveDeliveryAuto, InteractiveDeliveryWaitOnly)
	}
	if n.Mode == ModeHeadless && n.Backend != "" {
		return fmt.Errorf("%w: backend applies only to interactive seats (mode is headless)", ErrInvalidSpec)
	}
	if n.Supervisor != "" {
		if err := ValidateSeatName(n.Supervisor); err != nil {
			return fmt.Errorf("%w: invalid supervisor %q", ErrInvalidSpec, n.Supervisor)
		}
	}
	for _, field := range []string{s.Model, s.Effort, s.Resume, s.Cwd, s.Mode} {
		if hasASCIIControl(field) {
			return fmt.Errorf("%w: control characters are forbidden in launch spec fields", ErrInvalidSpec)
		}
	}
	for _, list := range [][]string{s.Workspaces, s.Tags, s.ExtraArgs} {
		for _, item := range list {
			if hasASCIIControl(item) {
				return fmt.Errorf("%w: control characters are forbidden in launch spec list fields", ErrInvalidSpec)
			}
		}
	}
	if err := validateAttachments(s.Attachments); err != nil {
		return err
	}
	if err := validateCompaction(s.Compaction, n.Mode, n.Backend, s.InteractiveDelivery); err != nil {
		return err
	}
	return nil
}

// Validate enforces the closed LaunchSpec contract for built-in harnesses.
func (s LaunchSpec) Validate() error {
	if err := s.ValidateCommon(); err != nil {
		return err
	}
	n := s.Normalize()
	if _, err := agentic.NormalizeSystemID(agentic.CanonicalSystemID(n.Harness)); err != nil {
		return fmt.Errorf("%w: invalid harness %q: %v", ErrInvalidSpec, n.Harness, err)
	}
	return nil
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateAttachments(attachments []AttachmentSpec) error {
	if len(attachments) > MaxAttachments {
		return fmt.Errorf("%w: at most %d attachments allowed (got %d)", ErrInvalidSpec, MaxAttachments, len(attachments))
	}
	seen := make(map[string]struct{}, len(attachments))
	for _, att := range attachments {
		if !validSlotPattern.MatchString(att.Slot) {
			return fmt.Errorf("%w: invalid attachment slot %q", ErrInvalidSpec, att.Slot)
		}
		if _, dup := seen[att.Slot]; dup {
			return fmt.Errorf("%w: duplicate attachment slot %q", ErrInvalidSpec, att.Slot)
		}
		seen[att.Slot] = struct{}{}
		if len(att.Params) > MaxAttachmentParams {
			return fmt.Errorf("%w: attachment %q exceeds max %d params", ErrInvalidSpec, att.Slot, MaxAttachmentParams)
		}
		for k, v := range att.Params {
			if !validSlotPattern.MatchString(k) {
				return fmt.Errorf("%w: attachment %q has invalid param key %q", ErrInvalidSpec, att.Slot, k)
			}
			if len(v) > MaxAttachmentParamValueBytes || hasASCIIControl(v) {
				return fmt.Errorf("%w: attachment %q param %q has invalid value", ErrInvalidSpec, att.Slot, k)
			}
		}
	}
	return nil
}

type launchSpecAlias LaunchSpec

var launchSpecAliasType = reflect.TypeOf(launchSpecAlias{})
var compactionSpecType = reflect.TypeOf(CompactionSpec{})

// UnmarshalJSON enforces the shared enclosing LaunchSpec boundary: UTF-8,
// MaxSpecBytes (256 KiB), bounded nesting depth, unique keys at every JSON
// object level, exact-case struct field names, and non-null object shape.
func (s *LaunchSpec) UnmarshalJSON(data []byte) error {
	if len(data) > MaxSpecBytes {
		return fmt.Errorf("%w: launch spec exceeds %d bytes", ErrInvalidSpec, MaxSpecBytes)
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: invalid UTF-8 in launch spec", ErrInvalidSpec)
	}
	tree, err := parseUniqueJSONValue(data, maxSpecJSONDepth)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	if err := checkExactStructKeys(tree, launchSpecAliasType); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	if obj, ok := tree.(map[string]any); ok {
		if rawDelivery, hasDelivery := obj["interactive_delivery"]; hasDelivery {
			if s, isStr := rawDelivery.(string); isStr && s == "" {
				return fmt.Errorf("%w: interactive_delivery must not be empty when present", ErrInvalidSpec)
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var alias launchSpecAlias
	if err := dec.Decode(&alias); err != nil {
		if errors.Is(err, ErrInvalidSpec) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%w: trailing JSON tokens", ErrInvalidSpec)
	}
	*s = LaunchSpec(alias)
	return nil
}

func parseUniqueJSONValue(raw []byte, maxDepth int) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := decodeUniqueToken(dec, 0, maxDepth)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON tokens")
	}
	return val, nil
}

func decodeUniqueToken(dec *json.Decoder, depth, maxDepth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("JSON nesting depth exceeds limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kt.(string)
			if !ok {
				return nil, errors.New("expected string key in JSON object")
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			val, err := decodeUniqueToken(dec, depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return nil, errors.New("malformed JSON object")
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			elem, err := decodeUniqueToken(dec, depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return nil, errors.New("malformed JSON array")
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}
}

func checkExactStructKeys(val any, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		if val == nil {
			return nil
		}
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("expected JSON object for %s", t.Name())
		}
		if t == compactionSpecType {
			return nil
		}
		type fieldSpec struct {
			typ     reflect.Type
			nonNull bool
		}
		fields := make(map[string]fieldSpec, t.NumField())
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, opts, _ := strings.Cut(tag, ",")
			if name == "" {
				name = f.Name
			}
			omit := strings.Contains(opts, "omitempty") || strings.Contains(opts, "omitzero")
			fields[name] = fieldSpec{typ: f.Type, nonNull: !omit && f.Type.Kind() == reflect.String}
		}
		for k, child := range obj {
			fs, ok := fields[k]
			if !ok {
				return fmt.Errorf("unknown or mis-cased JSON key %q", k)
			}
			if fs.nonNull && child == nil {
				return fmt.Errorf("field %q must not be null", k)
			}
			if err := checkExactStructKeys(child, fs.typ); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if val == nil {
			return nil
		}
		arr, ok := val.([]any)
		if !ok {
			return errors.New("expected JSON array")
		}
		for _, elem := range arr {
			if err := checkExactStructKeys(elem, t.Elem()); err != nil {
				return err
			}
		}
	case reflect.Map:
		if val == nil {
			return nil
		}
		if _, ok := val.(map[string]any); !ok {
			return errors.New("expected JSON map object")
		}
	}
	return nil
}

// DecodeSpec strictly parses JSON into a validated LaunchSpec, rejecting
// unknown fields, duplicate keys, mis-cased keys, and oversized payloads.
func DecodeSpec(raw []byte) (LaunchSpec, error) {
	if len(raw) > MaxSpecBytes {
		return LaunchSpec{}, fmt.Errorf("%w: launch spec exceeds %d bytes", ErrInvalidSpec, MaxSpecBytes)
	}
	var spec LaunchSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		if errors.Is(err, ErrInvalidSpec) {
			return LaunchSpec{}, err
		}
		return LaunchSpec{}, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	if err := spec.Validate(); err != nil {
		return LaunchSpec{}, err
	}
	spec = spec.Normalize()
	return spec, nil
}

// LoadSpec reads and validates seats/<name>/launch.json from path.
func LoadSpec(path string) (LaunchSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return LaunchSpec{}, err
	}
	return DecodeSpec(raw)
}

// SaveSpec validates and atomically writes LaunchSpec to path with 0600 mode.
func SaveSpec(path string, spec LaunchSpec) error {
	spec = spec.Normalize()
	if err := spec.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxSpecBytes {
		return fmt.Errorf("%w: serialized launch spec exceeds %d bytes", ErrInvalidSpec, MaxSpecBytes)
	}
	return writeFileAtomic0600(path, data)
}

// DecodeRuntime parses a RuntimeSnapshot from JSON.
func DecodeRuntime(raw []byte) (RuntimeSnapshot, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rt RuntimeSnapshot
	if err := dec.Decode(&rt); err != nil {
		return RuntimeSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidRuntime, err)
	}
	if rt.Version == "" {
		rt.Version = CurrentRuntimeVersion
	}
	if rt.Version != CurrentRuntimeVersion {
		return RuntimeSnapshot{}, fmt.Errorf("%w: unsupported version %q", ErrInvalidRuntime, rt.Version)
	}
	return rt, nil
}

// LoadRuntime reads runtime.json if present; returns os.ErrNotExist if absent.
func LoadRuntime(path string) (RuntimeSnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	return DecodeRuntime(raw)
}

// SaveRuntime atomically persists RuntimeSnapshot with 0600 permissions.
func SaveRuntime(path string, rt RuntimeSnapshot) error {
	if rt.Version == "" {
		rt.Version = CurrentRuntimeVersion
	}
	if err := ValidateSeatName(rt.Seat); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rt, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic0600(path, data)
}

// ApplyOverrides merges explicit CLI override fields onto base and reports
// whether any field changed.
func ApplyOverrides(base LaunchSpec, ov Overrides) (LaunchSpec, bool) {
	before := base.Normalize()
	out := before
	if ov.Environment != nil {
		out.Environment = strings.TrimSpace(*ov.Environment)
	}
	if ov.Harness != nil {
		out.Harness = agentic.CanonicalCuratorHarnessID(strings.TrimSpace(*ov.Harness))
	}
	if ov.Model != nil {
		out.Model = strings.TrimSpace(*ov.Model)
	}
	if ov.Effort != nil {
		out.Effort = strings.TrimSpace(*ov.Effort)
	}
	if ov.Permissions != nil {
		out.Permissions = strings.ToLower(strings.TrimSpace(*ov.Permissions))
	}
	if ov.Cwd != nil {
		out.Cwd = strings.TrimSpace(*ov.Cwd)
	}
	if ov.SetWorksp {
		out.Workspaces = slices.Clone(ov.Workspaces)
	}
	if ov.Resume != nil {
		out.Resume = strings.TrimSpace(*ov.Resume)
	}
	if ov.Supervisor != nil {
		out.Supervisor = strings.TrimSpace(*ov.Supervisor)
	}
	if ov.Backend != nil {
		out.Backend = strings.ToLower(strings.TrimSpace(*ov.Backend))
	}
	if ov.SetTags {
		out.Tags = slices.Clone(ov.Tags)
	}
	out = out.Normalize()
	if !out.Compaction.IsZero() && (out.Harness != before.Harness ||
		(out.Compaction.Action == string(sessiondriver.CompactionNativeSlash) && out.Backend != "" && out.Backend != BackendNative)) {
		// Clear stale runtime qualification when harness or backend changes; preserve declarative policy only.
		if out.Compaction.Policy != "" {
			out.Compaction = CompactionSpec{present: true, Policy: out.Compaction.Policy}
		} else {
			out.Compaction = CompactionSpec{}
		}
	}
	changed := out.Version != before.Version ||
		out.Seat != before.Seat ||
		out.Environment != before.Environment ||
		out.Harness != before.Harness ||
		out.Model != before.Model ||
		out.Effort != before.Effort ||
		out.Permissions != before.Permissions ||
		out.Cwd != before.Cwd ||
		out.Resume != before.Resume ||
		out.Supervisor != before.Supervisor ||
		out.Backend != before.Backend ||
		!slices.Equal(out.Workspaces, before.Workspaces) ||
		!slices.Equal(out.Tags, before.Tags)
	return out, changed
}

// ResolveResume resolves spec.Resume against an optional RuntimeSnapshot into
// (continueSession, resumeID, displayLabel).
func ResolveResume(spec LaunchSpec, rt *RuntimeSnapshot) (bool, string, string) {
	r := strings.TrimSpace(spec.Resume)
	switch {
	case r == "", strings.EqualFold(r, ResumeNew):
		return false, "", ResumeNew
	case strings.EqualFold(r, ResumeLast), strings.EqualFold(r, ResumeContinue):
		if rt != nil && strings.TrimSpace(rt.LastConversationID) != "" {
			id := strings.TrimSpace(rt.LastConversationID)
			return false, id, id
		}
		return true, "", ResumeLast
	default:
		return false, r, r
	}
}

// Compile translates a validated LaunchSpec and optional RuntimeSnapshot into a
// concrete Curator Runtime interactive launch plan via pkg/interactiverun.
func Compile(ctx context.Context, spec LaunchSpec, rt *RuntimeSnapshot, opts CompileOptions) (interactiverun.Result, error) {
	spec = spec.Normalize()
	if err := spec.Validate(); err != nil {
		return interactiverun.Result{}, err
	}
	cwd := spec.Cwd
	if cwd == "" {
		cwd = strings.TrimSpace(opts.FallbackCwd)
	}
	cont, resumeID, _ := ResolveResume(spec, rt)
	var nativeArgs []string
	if len(spec.ExtraArgs) > 0 || len(opts.NativeArgs) > 0 {
		nativeArgs = make([]string, 0, len(spec.ExtraArgs)+len(opts.NativeArgs))
		nativeArgs = append(nativeArgs, spec.ExtraArgs...)
		nativeArgs = append(nativeArgs, opts.NativeArgs...)
	}
	effort := spec.Effort
	if strings.EqualFold(strings.TrimSpace(spec.Effort), "none") {
		effort = ""
	}
	return interactiverun.Build(ctx, interactiverun.Request{
		EnvID:               spec.Harness,
		Home:                opts.Home,
		WorkDir:             cwd,
		Model:               spec.Model,
		Effort:              effort,
		PermissionMode:      agentic.PermissionMode(spec.Permissions),
		Continue:            cont,
		ResumeID:            resumeID,
		NativeArgs:          nativeArgs,
		Context:             opts.Context,
		Env:                 opts.Env,
		ToolRelease:         opts.ToolRelease,
		Registry:            opts.Registry,
		PermissionsPolicy:   opts.PermissionsPolicy,
		ExternalVendorModel: opts.ExternalVendorModel,
		ExternalProvider:    opts.ExternalProvider,
	})
}

// FormatBanner renders the mandatory crisp 1-line startup banner for a seat
// launch so operators never silently drift on stale overrides.
func FormatBanner(spec LaunchSpec, rt *RuntimeSnapshot, modeLabel string) string {
	spec = spec.Normalize()
	model := spec.Model
	if model == "" {
		model = "default"
	}
	effort := spec.Effort
	if effort == "" {
		effort = "default"
	}
	cwd := spec.Cwd
	if cwd == "" {
		cwd = "."
	}
	_, _, resumeLabel := ResolveResume(spec, rt)
	if modeLabel == "" {
		modeLabel = "up"
	}
	return fmt.Sprintf("seat=%s harness=%s model=%s effort=%s perms=%s backend=%s cwd=%s resume=%s [%s]",
		spec.Seat, spec.Harness, model, effort, spec.EffectivePermissions(), spec.EffectiveBackend(), cwd, resumeLabel, modeLabel)
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".launchspec-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
