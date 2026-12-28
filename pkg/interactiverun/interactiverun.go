// Package interactiverun builds harness-neutral interactive launch plans
// backed by pkg/agentic and the registered Curator Runtime system plugins.
//
// Callers such as `curator run` pass an environment identifier, optional
// Curator launch fragment, and harness-neutral operator options (model,
// reasoning effort, permission mode, continue/resume, native passthrough args)
// without importing system-specific packages or spelling provider flags.
package interactiverun

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/relux-works/curator-runtime-go/internal/launchenv"
	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/agy"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/claude"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/codex"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/kimi"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/muse"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/pi"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/pinative"
	"github.com/relux-works/curator-runtime-go/pkg/capabilitydrift"
	"github.com/relux-works/curator-runtime-go/pkg/runtimecatalog"
	"github.com/relux-works/curator-runtime-go/pkg/vendorplugin"

	_ "github.com/relux-works/curator-runtime-go/pkg/vendorplugin/vendors/alibaba"
	_ "github.com/relux-works/curator-runtime-go/pkg/vendorplugin/vendors/anthropic"
	_ "github.com/relux-works/curator-runtime-go/pkg/vendorplugin/vendors/google"
	_ "github.com/relux-works/curator-runtime-go/pkg/vendorplugin/vendors/moonshot"
	_ "github.com/relux-works/curator-runtime-go/pkg/vendorplugin/vendors/openai"
)

// ExternalVendorModel carries validated model metadata declared by an
// external vendor plugin (SPEC-004 Quadrant 2) so interactiverun.Build enforces
// exact effort support ("none"|"optional"|"required") and vocabulary through
// the owning built-in harness planner without consulting the built-in catalog.
type ExternalVendorModel struct {
	ID                  string
	AliasOf             string
	ContextWindowTokens int
	EffortSupport       string // "none", "optional", or "required"
	EffortVocabulary    []string
}

// Request describes a harness-neutral interactive launch to plan via Curator Runtime.
type Request struct {
	// EnvID is a Curator environment ID, alias, or canonical agentic SystemID.
	EnvID string
	// Home is the managed home path; if empty, derived from Context when present.
	Home string
	// WorkDir is the working directory for the launch.
	WorkDir string
	// Model is an optional model override. When empty, the harness default model
	// is used (DefaultModel=true).
	Model string
	// Effort is an optional reasoning-effort override (transported by Curator Runtime
	// or refused if the target harness declares EffortTransportNone).
	Effort string
	// PermissionMode is optional ("native" or "yolo"). Empty defers to Context
	// or native default.
	PermissionMode agentic.PermissionMode
	// Continue resumes the most recent session for the target harness.
	Continue bool
	// ResumeID resumes a specific session/conversation identifier.
	ResumeID string
	// NativeArgs are verbatim harness-native arguments forwarded after managed
	// flags (e.g., arguments after `--`).
	NativeArgs []string
	// Context is an optional decoded Curator launch fragment.
	Context *agentic.CuratorContext
	// Env is the parent process environment snapshot.
	Env []string
	// ToolRelease optionally pins the target binary release; when empty and
	// required (e.g., yolo mode or preflighted runtimes), Build probes it.
	ToolRelease string
	// Registry optionally overrides the built-in system registry (intended for
	// tests or callers with custom system registrations).
	Registry *agentic.Registry
	// PermissionsPolicy carries authoritative effective permission posture and
	// lock state independently of Context.
	PermissionsPolicy *agentic.PermissionsPolicy
	// ExternalVendorModel supplies validated external-vendor model metadata for
	// Quadrant 2 launches (external vendor x built-in harness).
	ExternalVendorModel *ExternalVendorModel
	// ExternalProvider carries a validated external vendor endpoint and overlay
	// into the owning built-in harness planner (Quadrant 2).
	ExternalProvider *agentic.ExternalProviderOverlay
}

// ErrPermissionLocked is returned when an operator requests yolo permission
// mode against a Curator fragment whose policy is globally locked to native.
var ErrPermissionLocked = errors.New("interactiverun: permission mode is locked by Curator policy")

// Result is the verified interactive launch plan produced by Build.
type Result struct {
	System         agentic.SystemID
	Binary         string
	Argv           []string
	Env            []string
	EnvOverlay     map[string]string
	EnvUnset       []string
	Home           string
	ToolRelease    string
	PermissionMode agentic.PermissionMode
}

// Build plans an interactive launch using Curator Runtime's single-source system
// plugins, probing binary/release evidence only when needed by the target
// system or requested permission posture.
func Build(ctx context.Context, req Request) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	canonical := agentic.CanonicalSystemID(strings.TrimSpace(req.EnvID))
	systemID, idErr := agentic.NormalizeSystemID(canonical)
	reg := req.Registry
	if reg == nil {
		reg = agentic.Default
	}
	sys, ok := reg.Lookup(systemID)

	// Validate the entire operator catalog before probing a target, including
	// for default-model launches and systems without an effort transport.
	modelID := strings.TrimSpace(req.Model)
	effort := strings.TrimSpace(req.Effort)
	if strings.EqualFold(effort, "none") {
		effort = ""
	}
	model := agentic.Model{ID: modelID}
	if req.ExternalVendorModel != nil {
		if idErr != nil {
			return Result{}, idErr
		}
		if !ok {
			return Result{}, fmt.Errorf("%w: %s", agentic.ErrUnknownSystem, systemID)
		}
		transport := sys.Capabilities().EffortTransport
		ext := req.ExternalVendorModel
		model.AliasOf = strings.TrimSpace(ext.AliasOf)
		model.ContextWindowTokens = ext.ContextWindowTokens
		switch ext.EffortSupport {
		case "none":
			if effort != "" {
				return Result{}, fmt.Errorf("%w: external model %q does not support reasoning effort %q", vendorplugin.ErrEffortNotInVocabulary, modelID, effort)
			}
			model.Effort = agentic.EffortSupportNone
		case "required":
			if effort == "" {
				return Result{}, fmt.Errorf("%w: external model %q requires reasoning effort", agentic.ErrEffortMissing, modelID)
			}
			if transport == agentic.EffortTransportNone {
				return Result{}, fmt.Errorf("%w: %s cannot transport effort for external model %q", agentic.ErrEffortNotTransportable, systemID, modelID)
			}
			if !slices.Contains(ext.EffortVocabulary, effort) {
				return Result{}, fmt.Errorf("%w: effort %q is not in external model %q vocabulary %v", vendorplugin.ErrEffortNotInVocabulary, effort, modelID, ext.EffortVocabulary)
			}
			model.Effort = agentic.EffortSupportRequired
		case "optional":
			if effort != "" {
				if transport == agentic.EffortTransportNone {
					return Result{}, fmt.Errorf("%w: %s cannot transport effort %q for external model %q", agentic.ErrEffortNotTransportable, systemID, effort, modelID)
				}
				if !slices.Contains(ext.EffortVocabulary, effort) {
					return Result{}, fmt.Errorf("%w: effort %q is not in external model %q vocabulary %v", vendorplugin.ErrEffortNotInVocabulary, effort, modelID, ext.EffortVocabulary)
				}
			}
			model.Effort = agentic.EffortSupportNone
		default:
			return Result{}, fmt.Errorf("%w: invalid external effort_support %q", vendorplugin.ErrEffortNotInVocabulary, ext.EffortSupport)
		}
	} else if reg == agentic.Default {
		transport := agentic.EffortTransportNone
		if ok {
			transport = sys.Capabilities().EffortTransport
		}
		resolved, err := resolveCatalogModel(vendorplugin.Default, systemID, modelID, effort, transport, req.Env)
		if err != nil {
			return Result{}, err
		}
		model.AliasOf = string(resolved.AliasOf)
		model.ContextWindowTokens = resolved.ContextWindowTokens
	}

	if idErr != nil {
		return Result{}, idErr
	}
	if !ok {
		return Result{}, fmt.Errorf("%w: %s", agentic.ErrUnknownSystem, systemID)
	}

	effectivePerm, permErr := resolveEffectivePermission(req.PermissionMode, req.Context, req.PermissionsPolicy)
	if permErr == nil && req.PermissionsPolicy != nil {
		polMode, err := req.PermissionsPolicy.Mode.Resolve()
		if err != nil {
			permErr = err
		} else if req.PermissionsPolicy.Locked && polMode == agentic.PermissionModeNative && effectivePerm == agentic.PermissionModeYolo {
			return Result{}, fmt.Errorf("%w: locked to %s", ErrPermissionLocked, polMode)
		}
	}
	if permErr == nil && req.Context != nil && req.Context.Permissions != nil && req.Context.Permissions.Locked && effectivePerm == agentic.PermissionModeYolo {
		return Result{}, fmt.Errorf("%w: locked to %s", ErrPermissionLocked, req.Context.Permissions.Mode)
	}
	toolRelease := strings.TrimSpace(req.ToolRelease)
	if req.Registry == nil {
		built, probedRelease, err := defaultRegistryForTarget(ctx, systemID, toolRelease, effectivePerm, req.Env)
		if err != nil {
			return Result{}, err
		}
		reg = built
		sys, ok = reg.Lookup(systemID)
		if !ok {
			return Result{}, fmt.Errorf("%w: %s", agentic.ErrUnknownSystem, systemID)
		}
		if toolRelease == "" {
			toolRelease = probedRelease
		}
	}

	home := strings.TrimSpace(req.Home)
	if home == "" && req.Context != nil {
		home = fragmentHome(req.Context)
	}

	if permErr == nil && effectivePerm == agentic.PermissionModeYolo && toolRelease == "" {
		if _, canProbe := sys.(agentic.ToolReleaseProber); canProbe {
			probed, err := agentic.ProbeToolRelease(ctx, sys, req.Env)
			if err != nil {
				return Result{}, err
			}
			toolRelease = probed
		}
	}

	_, supportsCuratorCtx := sys.(agentic.CuratorContextValidator)

	launchPerm := req.PermissionMode
	if launchPerm.IsZero() && effectivePerm == agentic.PermissionModeYolo {
		launchPerm = agentic.PermissionModeYolo
	}

	launchReq := agentic.LaunchRequest{
		System:             systemID,
		Model:              model,
		DefaultModel:       modelID == "",
		Effort:             effort,
		Home:               home,
		WorkDir:            strings.TrimSpace(req.WorkDir),
		PermissionMode:     launchPerm,
		ToolRelease:        toolRelease,
		InteractiveSession: agentic.InteractiveSession{Continue: req.Continue, ResumeID: strings.TrimSpace(req.ResumeID)},
		NativeArgs:         append([]string(nil), req.NativeArgs...),
		Env:                append([]string(nil), req.Env...),
		ExternalProvider:   req.ExternalProvider,
		PermissionsPolicy:  req.PermissionsPolicy,
	}
	if supportsCuratorCtx {
		launchReq.Context = req.Context
	}

	plan, err := agentic.BuildPlan(reg, launchReq, agentic.LaunchModeInteractive)
	if err != nil {
		return Result{}, capabilitydrift.EnrichReleaseError(string(systemID), toolRelease, err)
	}

	childEnv := plan.Env
	if !supportsCuratorCtx && req.Context != nil && len(req.Context.Env) > 0 {
		for k, v := range req.Context.Env {
			childEnv = agentic.SetEnvValue(childEnv, k, v)
		}
	}

	finalPerm := effectivePerm
	if finalPerm == "" {
		finalPerm = agentic.PermissionModeNative
	}
	return Result{
		System:         plan.System,
		Binary:         plan.Binary,
		Argv:           append([]string(nil), plan.Argv...),
		Env:            childEnv,
		EnvOverlay:     computeEnvOverlay(req.Env, childEnv, req.Context),
		EnvUnset:       append([]string(nil), plan.EnvUnset...),
		Home:           home,
		ToolRelease:    toolRelease,
		PermissionMode: finalPerm,
	}, nil
}

func defaultRegistryForTarget(ctx context.Context, target agentic.SystemID, toolRelease string, effectivePerm agentic.PermissionMode, env []string) (*agentic.Registry, string, error) {
	reg := agentic.NewRegistry()
	var agySys agentic.System = agy.New()
	probedRelease := ""
	if target == agySys.ID() {
		var rt agy.Runtime
		if release := strings.TrimSpace(toolRelease); release != "" && effectivePerm != agentic.PermissionModeYolo {
			path, err := launchenv.LookPathEffective(env, "agy")
			if err != nil {
				return nil, "", errors.Join(agentic.ErrToolReleaseUndetected, fmt.Errorf("agy: resolving the binary: %w", err))
			}
			rt = agy.Runtime{Executable: path, Version: release}
		} else {
			probed, err := agy.ProbeRuntime(ctx, env)
			if err != nil {
				return nil, "", err
			}
			rt = probed
		}
		agySys = agy.NewWithRuntime(rt)
		probedRelease = rt.Version
	}
	for _, sys := range []agentic.System{
		agySys,
		claude.New(),
		codex.New(),
		kimi.New(),
		muse.New(),
		pi.New(nil),
		pinative.New(),
	} {
		if err := reg.Register(sys); err != nil {
			return nil, "", err
		}
	}
	return reg, probedRelease, nil
}

func fragmentHome(frag *agentic.CuratorContext) string {
	if frag == nil {
		return ""
	}
	if frag.Home != nil && strings.TrimSpace(frag.Home.Path) != "" {
		return strings.TrimSpace(frag.Home.Path)
	}
	if homes, err := frag.MuseHomes(); err == nil && homes.Parent != "" {
		return homes.Parent
	}
	if len(frag.Env) == 1 {
		for _, v := range frag.Env {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func resolveEffectivePermission(requested agentic.PermissionMode, frag *agentic.CuratorContext, policy *agentic.PermissionsPolicy) (agentic.PermissionMode, error) {
	if !requested.IsZero() {
		return requested.Resolve()
	}
	if frag != nil && frag.Permissions != nil {
		switch frag.Permissions.Mode {
		case agentic.CuratorPermissionYolo:
			return agentic.PermissionModeYolo, nil
		case agentic.CuratorPermissionNative:
			return agentic.PermissionModeNative, nil
		}
	}
	if policy != nil && !policy.Mode.IsZero() {
		return policy.Mode.Resolve()
	}
	return agentic.PermissionModeNative, nil
}

// computeEnvOverlay returns ONLY environment entries added or modified by
// Curator Runtime or explicitly declared in the Curator launch fragment. Inherited
// ambient parent variables (including credentials/tokens) are never copied into
// the overlay map.
func computeEnvOverlay(parent, child []string, frag *agentic.CuratorContext) map[string]string {
	parentMap := make(map[string]string, len(parent))
	for _, entry := range parent {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			parentMap[k] = v
		}
	}
	overlay := map[string]string{}
	for _, entry := range child {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if prev, existed := parentMap[k]; !existed || prev != v {
			overlay[k] = v
		}
	}
	if frag != nil {
		for k, v := range frag.Env {
			overlay[k] = v
		}
	}
	return overlay
}

func resolveCatalogModel(reg *vendorplugin.Registry, systemID agentic.SystemID, modelID, effort string, transport agentic.EffortTransport, env []string) (vendorplugin.Model, error) {
	if err := runtimecatalog.CheckNoLegacyCatalog(env); err != nil {
		return vendorplugin.Model{}, err
	}
	opCatalog, err := runtimecatalog.LoadOperatorModelCatalog(env)
	if err != nil {
		return vendorplugin.Model{}, err
	}
	vendorIDs := reg.VendorIDs()
	vendors := make([]vendorplugin.Vendor, 0, len(vendorIDs))
	for _, vid := range vendorIDs {
		if v, ok := reg.Lookup(vid); ok {
			vendors = append(vendors, v)
		}
	}
	effectiveVendors, err := opCatalog.ApplyAll(vendors)
	if err != nil || modelID == "" {
		return vendorplugin.Model{}, err
	}

	var resolved vendorplugin.Model
	var conflictingMetadata bool
	hasRequired := false
	hasNone := false
	var rejectedRequired vendorplugin.Model
	inspectModel := func(m vendorplugin.Model) {
		if string(m.ID) != modelID || !slices.Contains(m.Systems, systemID) {
			return
		}
		if resolved.ID == "" {
			resolved = m
		} else if resolved.AliasOf != m.AliasOf || resolved.ContextWindowTokens != m.ContextWindowTokens {
			conflictingMetadata = true
		}
		if effort == "" || transport == agentic.EffortTransportNone {
			return
		}
		if m.Effort.Support == agentic.EffortSupportNone {
			hasNone = true
			return
		}
		if m.Effort.Support == agentic.EffortSupportRequired {
			hasRequired = true
			if !m.Effort.Accepts(effort) && rejectedRequired.ID == "" {
				rejectedRequired = m
			}
		}
	}

	for _, effective := range effectiveVendors {
		for _, m := range effective.Models() {
			inspectModel(m)
		}
	}
	for _, decl := range reg.RuntimeDeclarations() {
		for _, m := range decl.Models {
			inspectModel(m)
		}
	}

	if hasRequired && hasNone {
		return vendorplugin.Model{}, fmt.Errorf("%w: conflicting catalog effort declarations for model %q under runtime %s", vendorplugin.ErrEffortNotInVocabulary, modelID, systemID)
	}
	if rejectedRequired.ID != "" {
		accepted := make([]string, 0, len(rejectedRequired.Effort.Vocabulary)+len(rejectedRequired.Effort.OperatorAccepts))
		accepted = append(accepted, rejectedRequired.Effort.Vocabulary...)
		accepted = append(accepted, rejectedRequired.Effort.OperatorAccepts...)
		return vendorplugin.Model{}, fmt.Errorf("%w: effort %q is not in %s vocabulary for runtime %s (accepted %v, recommended %q)", vendorplugin.ErrEffortNotInVocabulary, effort, modelID, systemID, accepted, rejectedRequired.Effort.Recommended)
	}
	if conflictingMetadata {
		return vendorplugin.Model{}, &runtimecatalog.Refusal{
			Kind: runtimecatalog.RefusalConflicting, File: runtimecatalog.CatalogFile, Subject: modelID,
		}
	}
	return resolved, nil
}
