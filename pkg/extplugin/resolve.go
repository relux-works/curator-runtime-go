package extplugin

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/interactiverun"
	"github.com/relux-works/curator-runtime-go/pkg/launchspec"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"github.com/relux-works/curator-runtime-go/pkg/runtimecatalog"
	"github.com/relux-works/curator-runtime-go/pkg/vendorplugin"
)

// CompileRequest carries the normalized launch-compile inputs into the
// deterministic 4-quadrant external-plugin orchestrator (SPEC-005 CR-HPLUG-006).
type CompileRequest struct {
	Spec              *launchspec.LaunchSpec
	Runtime           *launchspec.RuntimeSnapshot
	EnvID             string
	Home              string
	WorkDir           string
	FallbackCwd       string
	Model             string
	Effort            string
	PermissionMode    string
	Continue          bool
	ResumeID          string
	NativeArgs        []string
	Context           *agentic.CuratorContext
	Env               []string
	ToolRelease       string
	BannerMode        string
	PermissionsPolicy *agentic.PermissionsPolicy
	AuthEnvPresent    map[string]bool
}

// CompileResult extends interactiverun.Result with external-plugin launch fields.
type CompileResult struct {
	System             string
	Binary             string
	Argv               []string
	Env                []string
	EnvOverlay         map[string]string
	EnvUnset           []string
	Home               string
	ToolRelease        string
	PermissionMode     string
	Banner             string
	CredentialBindings []pluginsdk.CredentialBinding
	StructuredAdapter  *pluginsdk.StructuredAdapter
}

// ResolveAndCompile executes deterministic 4-quadrant launch compilation:
//
//	Q1: BuiltInVendor  x BuiltInHarness  (unchanged built-in path)
//	Q2: PluginVendor   x BuiltInHarness  (vendor overlay -> owning harness BuildPlan)
//	Q3: BuiltInVendor  x PluginHarness   (builtin vendor descriptor -> harness plan_launch)
//	Q4: PluginVendor   x PluginHarness   (vendor overlay (no secrets) -> harness plan_launch)
func (r *EffectiveRegistry) ResolveAndCompile(ctx context.Context, req CompileRequest) (CompileResult, error) {
	rawHarness, rawModel, effort, permStr, modeStr, backendStr, workDir, resumeSpec, extraArgs, err := normalizeCompileInputs(req)
	if err != nil {
		return CompileResult{}, err
	}

	// Step 1: Harness classification
	isBuiltInHarness := IsBuiltInHarness(rawHarness)
	canonicalHarness := rawHarness
	if isBuiltInHarness {
		canonicalHarness = CanonicalHarnessKey(rawHarness)
	} else {
		hEntry, exists := r.Plugins.Harnesses[rawHarness]
		if !exists {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnknownHarness, fmt.Sprintf("unknown harness %q", rawHarness), "")
		}
		if !hEntry.IsEnabled() {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("harness plugin %q is disabled", rawHarness), "")
		}
		if modeStr == launchspec.ModeHeadless {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnsupportedMode, "headless mode is unsupported for external harness plugins in v1", "")
		}
		if backendStr == "acp" {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnsupportedMode, "live acp backend activation is deferred in v1", "")
		}
	}

	// Enforce authoritative permission policy before invoking any plugin (P0-4).
	effectivePerm := agentic.PermissionMode(permStr)
	if effectivePerm == "" && req.Context != nil && req.Context.Permissions != nil {
		effectivePerm = agentic.PermissionMode(req.Context.Permissions.Mode)
	}
	if effectivePerm == "" && req.PermissionsPolicy != nil && !req.PermissionsPolicy.Mode.IsZero() {
		effectivePerm = req.PermissionsPolicy.Mode
	}
	resolvedPerm, permErr := effectivePerm.Resolve()
	if permErr != nil {
		return CompileResult{}, permErr
	}
	if req.PermissionsPolicy != nil {
		polMode, err := req.PermissionsPolicy.Mode.Resolve()
		if err != nil {
			return CompileResult{}, err
		}
		if req.PermissionsPolicy.Locked && polMode == agentic.PermissionModeNative && resolvedPerm == agentic.PermissionModeYolo {
			return CompileResult{}, fmt.Errorf("%w: locked to %s", interactiverun.ErrPermissionLocked, polMode)
		}
	}
	if req.Context != nil && req.Context.Permissions != nil && req.Context.Permissions.Locked && resolvedPerm == agentic.PermissionModeYolo {
		return CompileResult{}, fmt.Errorf("%w: locked to %s", interactiverun.ErrPermissionLocked, req.Context.Permissions.Mode)
	}
	banner := ""
	if req.Spec != nil {
		bSpec := req.Spec.Normalize()
		if req.Continue {
			bSpec.Resume = launchspec.ResumeLast
		} else if rid := strings.TrimSpace(req.ResumeID); rid != "" {
			bSpec.Resume = rid
		}
		bSpec.Permissions = string(resolvedPerm)
		banner = launchspec.FormatBanner(bSpec, req.Runtime, req.BannerMode)
	}

	// Step 2: Deterministic Vendor & Model Resolution (SPEC-005 CR-HPLUG-006 #2)
	selectedVendor, vendorIsPlugin, resolvedModel, err := r.selectVendorAndModel(ctx, canonicalHarness, isBuiltInHarness, rawModel, req.Env)
	if err != nil {
		return CompileResult{}, err
	}

	// Quadrant 1: BuiltInVendor x BuiltInHarness -> unchanged built-in path
	if isBuiltInHarness && !vendorIsPlugin {
		if selectedVendor != "" {
			if err := validateBuiltInVendorSelection(selectedVendor, canonicalHarness, resolvedModel, req.Env); err != nil {
				return CompileResult{}, err
			}
		}
		res, err := compileBuiltIn(ctx, req, nil, nil)
		if err != nil {
			return CompileResult{}, err
		}
		return CompileResult{
			System:         string(res.System),
			Binary:         res.Binary,
			Argv:           res.Argv,
			Env:            res.Env,
			EnvOverlay:     res.EnvOverlay,
			EnvUnset:       res.EnvUnset,
			Home:           res.Home,
			ToolRelease:    res.ToolRelease,
			PermissionMode: string(res.PermissionMode),
			Banner:         banner,
		}, nil
	}

	// Quadrant 2: PluginVendor x BuiltInHarness -> compose through owning built-in harness planner!
	if isBuiltInHarness && vendorIsPlugin {
		return r.compileQ2(ctx, req, selectedVendor, canonicalHarness, resolvedModel, effort, banner)
	}

	// Quadrant 3 & 4: External Harness Plugin
	return r.compileExternalHarness(ctx, req, canonicalHarness, selectedVendor, vendorIsPlugin, resolvedModel, effort, string(resolvedPerm), workDir, resumeSpec, extraArgs, banner)
}

func (r *EffectiveRegistry) selectVendorAndModel(
	ctx context.Context,
	canonicalHarness string,
	isBuiltInHarness bool,
	rawModel string,
	env []string,
) (vendorID string, isPlugin bool, modelID string, err error) {
	binding, hasBinding := r.Plugins.Bindings[canonicalHarness]

	// (a) Exact match in plugins.bindings[harness].model_vendors[raw_model]
	if hasBinding && rawModel != "" {
		if boundVendor, ok := binding.ModelVendors[rawModel]; ok {
			return boundVendor, !IsBuiltInVendor(boundVendor), rawModel, nil
		}
	}

	// Check exact built-in (including effective operator catalog.toml) model BEFORE
	// implicit prefix splitting or default_vendor routing (P1-4 / P1-8).
	if isBuiltInHarness && rawModel != "" {
		matchedBuiltIn, catErr := isBuiltInCatalogModelForHarness(canonicalHarness, rawModel, env)
		if catErr != nil {
			return "", false, "", catErr
		}
		if matchedBuiltIn {
			return "", false, rawModel, nil
		}
	}

	// (b) Explicit registered external vendor prefix "<plugin_vendor>/<model>"
	if pfx, rest, hasSlash := strings.Cut(rawModel, "/"); hasSlash {
		if vEntry, exists := r.Plugins.Vendors[pfx]; exists {
			if !vEntry.IsEnabled() {
				return "", false, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("vendor plugin %q is disabled", pfx), "")
			}
			if rest == "" {
				return "", false, "", pluginsdk.NewPluginError(pluginsdk.ErrUnknownModel, fmt.Sprintf("empty model suffix after vendor prefix %q", pfx), "")
			}
			return pfx, true, rest, nil
		}
	}

	// (c) Explicit default_vendor binding for this harness
	if hasBinding && binding.DefaultVendor != "" {
		return binding.DefaultVendor, !IsBuiltInVendor(binding.DefaultVendor), rawModel, nil
	}

	// (d) Built-in harness fallback: empty model or built-in catalog -> Q1; else scan enabled compatible vendor plugins
	if isBuiltInHarness {
		if rawModel == "" {
			return "", false, "", nil
		}
		matches, err := r.findMatchingVendorPlugins(ctx, canonicalHarness, rawModel)
		if err != nil {
			return "", false, "", err
		}
		switch len(matches) {
		case 0:
			return "", false, rawModel, nil // fall through to Q1 built-in error path
		case 1:
			return matches[0], true, rawModel, nil
		default:
			return "", false, "", pluginsdk.NewPluginError(pluginsdk.ErrAmbiguousVendorModel, fmt.Sprintf("model %q matches multiple vendor plugins (%s); qualify as <vendor>/<model> or bind in plugins.bindings.%s", rawModel, strings.Join(matches, ","), canonicalHarness), "")
		}
	}

	// (e) External harness plugin without explicit binding or prefix:
	// allow ONLY if allowed_vendors names exactly 1 unambiguous vendor.
	hEntry := r.Plugins.Harnesses[canonicalHarness]
	if len(hEntry.AllowedVendors) == 1 {
		v := hEntry.AllowedVendors[0]
		return v, !IsBuiltInVendor(v), rawModel, nil
	}
	return "", false, "", pluginsdk.NewPluginError(pluginsdk.ErrUnboundVendor, fmt.Sprintf("external harness %q has no bound vendor; configure plugins.bindings.%s or qualify model as <vendor>/<model>", canonicalHarness, canonicalHarness), "")
}

func (r *EffectiveRegistry) findMatchingVendorPlugins(ctx context.Context, harness, model string) ([]string, error) {
	ids := make([]string, 0, len(r.Plugins.Vendors))
	for id := range r.Plugins.Vendors {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var matches []string
	for _, id := range ids {
		entry := r.Plugins.Vendors[id]
		if !entry.IsEnabled() {
			continue
		}
		if len(entry.AllowedHarnesses) > 0 && !containsString(entry.AllowedHarnesses, harness) {
			continue
		}
		m, err := r.CallVendorManifest(ctx, id)
		if err != nil {
			return nil, err
		}
		if !containsString(m.CompatibleHarnesses, harness) {
			continue
		}
		if mod := findModelSpec(&m, model, harness); mod != nil {
			matches = append(matches, id)
		}
	}
	return matches, nil
}

func (r *EffectiveRegistry) compileQ2(
	ctx context.Context,
	req CompileRequest,
	vendorID, canonicalHarness, modelID, effort, banner string,
) (CompileResult, error) {
	vEntry, ok := r.Plugins.Vendors[vendorID]
	if !ok {
		return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("unknown vendor plugin %q", vendorID), "")
	}
	if !vEntry.IsEnabled() {
		return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("vendor plugin %q is disabled", vendorID), "")
	}
	if len(vEntry.AllowedHarnesses) > 0 && !containsString(vEntry.AllowedHarnesses, canonicalHarness) {
		return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleHarness, fmt.Sprintf("harness %q not in vendor %q allowed_harnesses", canonicalHarness, vendorID), "")
	}
	manifest, err := r.CallVendorManifest(ctx, vendorID)
	if err != nil {
		return CompileResult{}, err
	}
	if !containsString(manifest.CompatibleHarnesses, canonicalHarness) {
		return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleHarness, fmt.Sprintf("vendor %q manifest does not support harness %q", vendorID, canonicalHarness), "")
	}
	if modelID == "" {
		modelID = manifest.DefaultModel
	}
	modSpec := findModelSpec(&manifest, modelID, canonicalHarness)
	if modSpec == nil {
		return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnknownModel, fmt.Sprintf("model %q not declared by vendor %q for harness %q", modelID, vendorID, canonicalHarness), "")
	}
	if err := validateExternalEffort(modSpec, effort); err != nil {
		return CompileResult{}, err
	}
	overlay, err := r.CallVendorResolveOverlay(ctx, vendorID, &manifest, modSpec, canonicalHarness, effort, true, nil, req.AuthEnvPresent)
	if err != nil {
		return CompileResult{}, err
	}
	if overlay.Endpoint == nil {
		return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginInvalidResponse, "Quadrant 2 overlay targeting built-in harness requires endpoint", "")
	}
	// Derive single EnvKey for Codex provider table when exactly one credential ref exists.
	envKey := ""
	bindings := make([]pluginsdk.CredentialBinding, 0, len(overlay.CredentialEnvRefs))
	targets := make([]string, 0, len(overlay.CredentialEnvRefs))
	for target := range overlay.CredentialEnvRefs {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	for _, target := range targets {
		source := overlay.CredentialEnvRefs[target]
		if envKey == "" {
			envKey = target
		}
		bindings = append(bindings, pluginsdk.CredentialBinding{
			VendorID:     vendorID,
			VendorOrigin: "plugin",
			SourceEnv:    source,
			TargetEnv:    target,
		})
	}
	epOverlay := &agentic.ExternalProviderOverlay{
		ProviderID:   overlay.Endpoint.ProviderID,
		BaseURL:      overlay.Endpoint.BaseURL,
		WireProtocol: overlay.WireProtocol,
		EnvKey:       envKey,
		HTTPHeaders:  maps.Clone(overlay.Endpoint.Headers),
		Env:          maps.Clone(overlay.Env),
		EnvUnset:     slices.Clone(overlay.EnvUnset),
	}
	extModel := &interactiverun.ExternalVendorModel{
		ID:                  overlay.ModelWireID,
		AliasOf:             modSpec.AliasOf,
		ContextWindowTokens: modSpec.ContextWindow,
		EffortSupport:       modSpec.EffortSupport,
		EffortVocabulary:    slices.Clone(modSpec.EffortVocabulary),
	}
	// Rewrite model to wire ID inside a cloned CompileRequest so owning harness builds argv cleanly.
	q2Req := req
	if q2Req.Spec != nil {
		specCopy := *q2Req.Spec
		specCopy.Model = overlay.ModelWireID
		q2Req.Spec = &specCopy
	} else {
		q2Req.Model = overlay.ModelWireID
	}
	res, err := compileBuiltIn(ctx, q2Req, extModel, epOverlay)
	if err != nil {
		return CompileResult{}, err
	}
	return CompileResult{
		System:             string(res.System),
		Binary:             res.Binary,
		Argv:               res.Argv,
		Env:                res.Env,
		EnvOverlay:         res.EnvOverlay,
		EnvUnset:           res.EnvUnset,
		Home:               res.Home,
		ToolRelease:        res.ToolRelease,
		PermissionMode:     string(res.PermissionMode),
		Banner:             banner,
		CredentialBindings: bindings,
	}, nil
}

func (r *EffectiveRegistry) compileExternalHarness(
	ctx context.Context,
	req CompileRequest,
	harnessID, vendorID string,
	vendorIsPlugin bool,
	modelID, effort, permStr, workDir string,
	resumeSpec pluginsdk.ResumeSpec,
	extraArgs []string,
	banner string,
) (CompileResult, error) {
	hEntry := r.Plugins.Harnesses[harnessID]
	if len(hEntry.AllowedVendors) > 0 && !containsString(hEntry.AllowedVendors, vendorID) {
		return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("vendor %q not in harness %q allowed_vendors", vendorID, harnessID), "")
	}
	hManifest, err := r.CallHarnessManifest(ctx, harnessID)
	if err != nil {
		return CompileResult{}, err
	}

	// Operator-granted credential targets intersected with harness manifest targets (or operator list directly).
	effectiveHarnessTargets := hEntry.AllowedCredentialTargets
	if len(hManifest.AllowedCredentialTargets) > 0 {
		filtered := make([]string, 0, len(effectiveHarnessTargets))
		for _, t := range effectiveHarnessTargets {
			if containsString(hManifest.AllowedCredentialTargets, t) || pluginsdk.IsAdmittedCredentialTarget(t, nil) {
				filtered = append(filtered, t)
			}
		}
		effectiveHarnessTargets = filtered
	}

	var vd pluginsdk.VendorDescriptor
	var bindings []pluginsdk.CredentialBinding

	if !vendorIsPlugin {
		// Quadrant 3: BuiltInVendor x PluginHarness
		vid, err := vendorplugin.NormalizeVendorID(vendorID)
		if err != nil {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, err.Error(), "")
		}
		v, ok := vendorplugin.Default.Lookup(vid)
		if !ok {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("unknown built-in vendor %q", vendorID), "")
		}
		wireProto, defaultAuthEnv, hasMeta := vendorplugin.WireMetadata(v)
		if !hasMeta || !containsString(hManifest.SupportedWireProtocols, wireProto) {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("harness %q does not support vendor %q wire_protocol %q", harnessID, vendorID, wireProto), "")
		}
		if modelID == "" {
			models := v.Models()
			if len(models) == 0 {
				return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnknownModel, fmt.Sprintf("vendor %q declares no models", vendorID), "")
			}
			modelID = string(models[0].ID)
		}
		foundModel := false
		for _, m := range v.Models() {
			if string(m.ID) == modelID {
				foundModel = true
				if m.Effort.Support == agentic.EffortSupportNone && effort != "" {
					return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrEffortInvalid, fmt.Sprintf("model %q does not accept effort %q", modelID, effort), "")
				}
				if m.Effort.Support == agentic.EffortSupportRequired {
					if effort == "" {
						return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrEffortInvalid, fmt.Sprintf("model %q requires effort", modelID), "")
					}
					if !m.Effort.Accepts(effort) {
						return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrEffortInvalid, fmt.Sprintf("effort %q not in model %q vocabulary", effort, modelID), "")
					}
					if hManifest.EffortTransport == pluginsdk.EffortTransportNone {
						return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrEffortInvalid, fmt.Sprintf("harness %q cannot transport required effort", harnessID), "")
					}
				}
				break
			}
		}
		if !foundModel {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnknownModel, fmt.Sprintf("model %q not found in built-in vendor %q", modelID, vendorID), "")
		}
		var credNames []string
		// P0-2 Q3 grant: identity binding ONLY when defaultAuthEnv is granted in harness allowed_credential_targets!
		if defaultAuthEnv != "" && containsString(effectiveHarnessTargets, defaultAuthEnv) {
			credNames = []string{defaultAuthEnv}
			bindings = append(bindings, pluginsdk.CredentialBinding{
				VendorID:     vendorID,
				VendorOrigin: "builtin",
				SourceEnv:    defaultAuthEnv,
				TargetEnv:    defaultAuthEnv,
			})
		}
		vd = pluginsdk.VendorDescriptor{
			VendorID:           vendorID,
			Origin:             "builtin",
			WireProtocol:       wireProto,
			ModelWireID:        modelID,
			CredentialEnvNames: credNames,
		}
	} else {
		// Quadrant 4: PluginVendor x PluginHarness (zero secrets cross vendor -> harness!)
		vEntry, ok := r.Plugins.Vendors[vendorID]
		if !ok {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("unknown vendor plugin %q", vendorID), "")
		}
		if !vEntry.IsEnabled() {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginDisabled, fmt.Sprintf("vendor plugin %q is disabled", vendorID), "")
		}
		if len(vEntry.AllowedHarnesses) > 0 && !containsString(vEntry.AllowedHarnesses, harnessID) {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleHarness, fmt.Sprintf("harness %q not in vendor %q allowed_harnesses", harnessID, vendorID), "")
		}
		vManifest, err := r.CallVendorManifest(ctx, vendorID)
		if err != nil {
			return CompileResult{}, err
		}
		if !containsString(vManifest.CompatibleHarnesses, harnessID) {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleHarness, fmt.Sprintf("vendor %q does not declare harness %q compatible", vendorID, harnessID), "")
		}
		if modelID == "" {
			modelID = vManifest.DefaultModel
		}
		modSpec := findModelSpec(&vManifest, modelID, harnessID)
		if modSpec == nil {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnknownModel, fmt.Sprintf("model %q not declared by vendor %q for harness %q", modelID, vendorID, harnessID), "")
		}
		if !containsString(hManifest.SupportedWireProtocols, modSpec.WireProtocol) {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("harness %q does not support wire_protocol %q", harnessID, modSpec.WireProtocol), "")
		}
		if err := validateExternalEffort(modSpec, effort); err != nil {
			return CompileResult{}, err
		}
		if effort != "" && hManifest.EffortTransport == pluginsdk.EffortTransportNone {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrEffortInvalid, fmt.Sprintf("harness %q declares effort_transport=none", harnessID), "")
		}
		ov, err := r.CallVendorResolveOverlay(ctx, vendorID, &vManifest, modSpec, harnessID, effort, false, effectiveHarnessTargets, req.AuthEnvPresent)
		if err != nil {
			return CompileResult{}, err
		}
		// P0-2 Q4 intersection: EVERY target in credential_env_refs MUST be in effectiveHarnessTargets!
		credTargets := make([]string, 0, len(ov.CredentialEnvRefs))
		for target := range ov.CredentialEnvRefs {
			if !containsString(effectiveHarnessTargets, target) {
				return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrUnauthorizedAuthEnv, fmt.Sprintf("credential target %q not granted on harness %q allowed_credential_targets", target, harnessID), "")
			}
			credTargets = append(credTargets, target)
		}
		sort.Strings(credTargets)
		for _, target := range credTargets {
			bindings = append(bindings, pluginsdk.CredentialBinding{
				VendorID:     vendorID,
				VendorOrigin: "plugin",
				SourceEnv:    ov.CredentialEnvRefs[target],
				TargetEnv:    target,
			})
		}
		vd = pluginsdk.VendorDescriptor{
			VendorID:           vendorID,
			Origin:             "plugin",
			WireProtocol:       ov.WireProtocol,
			ModelWireID:        ov.ModelWireID,
			Endpoint:           ov.Endpoint,
			Env:                ov.Env,
			EnvUnset:           ov.EnvUnset,
			CredentialEnvNames: credTargets,
			ExtraArgs:          ov.ExtraArgs,
		}
	}

	if len(extraArgs) > 32 {
		return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginRequestTooLarge, "plan_launch extra_args exceeds 32 entries", "")
	}
	for _, a := range extraArgs {
		if len(a) > 2048 || strings.ContainsRune(a, '\x00') {
			return CompileResult{}, pluginsdk.NewPluginError(pluginsdk.ErrPluginRequestTooLarge, "plan_launch extra_args element exceeds 2048 bytes or contains NUL", "")
		}
	}

	plan, err := r.CallHarnessPlanLaunch(ctx, harnessID, pluginsdk.PlanLaunchPayload{
		Harness:          harnessID,
		Mode:             "interactive",
		Model:            vd.ModelWireID,
		Effort:           effort,
		Permissions:      permStr,
		WorkDir:          workDir,
		Resume:           resumeSpec,
		ExtraArgs:        extraArgs,
		VendorDescriptor: vd,
	})
	if err != nil {
		return CompileResult{}, err
	}

	// Filter CredentialBindings strictly to what the harness actually requested (subset validated above).
	finalBindings := make([]pluginsdk.CredentialBinding, 0, len(bindings))
	for _, b := range bindings {
		if len(plan.CredentialEnvNames) == 0 || containsString(plan.CredentialEnvNames, b.TargetEnv) {
			finalBindings = append(finalBindings, b)
		}
	}

	envOverlay := map[string]string{}
	for k, v := range vd.Env {
		envOverlay[k] = v
	}
	for k, v := range plan.Env {
		envOverlay[k] = v
	}
	var envUnset []string
	for _, k := range append(slices.Clone(vd.EnvUnset), plan.EnvUnset...) {
		if !containsString(envUnset, k) {
			envUnset = append(envUnset, k)
		}
	}
	sort.Strings(envUnset)

	envKeys := make([]string, 0, len(envOverlay))
	for k := range envOverlay {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	outEnv := make([]string, 0, len(envKeys))
	for _, k := range envKeys {
		outEnv = append(outEnv, k+"="+envOverlay[k])
	}

	sa := plan.StructuredAdapter
	if sa == nil {
		sa = hManifest.StructuredAdapter
	}

	return CompileResult{
		System:             harnessID,
		Binary:             plan.Binary,
		Argv:               plan.Argv,
		Env:                outEnv,
		EnvOverlay:         envOverlay,
		EnvUnset:           envUnset,
		Home:               "",
		PermissionMode:     plan.PermissionMode,
		Banner:             banner,
		CredentialBindings: finalBindings,
		StructuredAdapter:  sa,
	}, nil
}

func compileBuiltIn(
	ctx context.Context,
	req CompileRequest,
	extModel *interactiverun.ExternalVendorModel,
	extProvider *agentic.ExternalProviderOverlay,
) (interactiverun.Result, error) {
	if req.Spec != nil {
		spec := *req.Spec
		if req.Continue {
			spec.Resume = launchspec.ResumeLast
		} else if rid := strings.TrimSpace(req.ResumeID); rid != "" {
			spec.Resume = rid
		}
		return launchspec.Compile(ctx, spec, req.Runtime, launchspec.CompileOptions{
			Home:                req.Home,
			FallbackCwd:         req.FallbackCwd,
			Context:             req.Context,
			Env:                 req.Env,
			NativeArgs:          req.NativeArgs,
			ToolRelease:         req.ToolRelease,
			PermissionsPolicy:   req.PermissionsPolicy,
			ExternalVendorModel: extModel,
			ExternalProvider:    extProvider,
		})
	}
	return interactiverun.Build(ctx, interactiverun.Request{
		EnvID:               req.EnvID,
		Home:                req.Home,
		WorkDir:             req.WorkDir,
		Model:               req.Model,
		Effort:              req.Effort,
		PermissionMode:      agentic.PermissionMode(req.PermissionMode),
		Continue:            req.Continue,
		ResumeID:            req.ResumeID,
		NativeArgs:          req.NativeArgs,
		Context:             req.Context,
		Env:                 req.Env,
		ToolRelease:         req.ToolRelease,
		PermissionsPolicy:   req.PermissionsPolicy,
		ExternalVendorModel: extModel,
		ExternalProvider:    extProvider,
	})
}

func normalizeCompileInputs(req CompileRequest) (
	harness, model, effort, perm, mode, backend, workDir string,
	resume pluginsdk.ResumeSpec,
	extraArgs []string,
	err error,
) {
	if req.Spec != nil {
		rawBackend := strings.ToLower(strings.TrimSpace(req.Spec.Backend))
		rawH := strings.TrimSpace(req.Spec.Harness)
		specToValidate := *req.Spec
		if !IsBuiltInHarness(rawH) && rawBackend == "acp" {
			// Defer external backend="acp" to Step 1 so common fields validate first while emitting unsupported_mode.
			specToValidate.Backend = ""
		}
		if err := specToValidate.ValidateCommon(); err != nil {
			return "", "", "", "", "", "", "", pluginsdk.ResumeSpec{}, nil, err
		}
		spec := req.Spec.Normalize()
		if req.Continue && strings.TrimSpace(req.ResumeID) != "" {
			return "", "", "", "", "", "", "", pluginsdk.ResumeSpec{}, nil, fmt.Errorf("cannot combine continue and resume_id")
		}
		if req.Continue {
			spec.Resume = launchspec.ResumeLast
		} else if rid := strings.TrimSpace(req.ResumeID); rid != "" {
			spec.Resume = rid
		}
		harness = spec.Harness
		model = spec.Model
		effort = spec.Effort
		if strings.EqualFold(effort, "none") {
			effort = ""
		}
		perm = spec.Permissions
		mode = spec.Mode
		backend = spec.Backend
		workDir = spec.Cwd
		if workDir == "" {
			workDir = strings.TrimSpace(req.FallbackCwd)
		}
		cont, rid, _ := launchspec.ResolveResume(spec, req.Runtime)
		if cont {
			resume = pluginsdk.ResumeSpec{Mode: "last"}
		} else if rid != "" {
			resume = pluginsdk.ResumeSpec{Mode: "id", SessionID: rid}
		} else {
			resume = pluginsdk.ResumeSpec{Mode: "none"}
		}
		extraArgs = append(slices.Clone(spec.ExtraArgs), req.NativeArgs...)
		return harness, model, effort, perm, mode, backend, workDir, resume, extraArgs, nil
	}
	harness = strings.TrimSpace(req.EnvID)
	model = strings.TrimSpace(req.Model)
	effort = strings.TrimSpace(req.Effort)
	if strings.EqualFold(effort, "none") {
		effort = ""
	}
	perm = strings.TrimSpace(req.PermissionMode)
	workDir = strings.TrimSpace(req.WorkDir)
	if req.Continue && strings.TrimSpace(req.ResumeID) != "" {
		return "", "", "", "", "", "", "", pluginsdk.ResumeSpec{}, nil, fmt.Errorf("cannot combine continue and resume_id")
	}
	if req.Continue {
		resume = pluginsdk.ResumeSpec{Mode: "last"}
	} else if rid := strings.TrimSpace(req.ResumeID); rid != "" {
		resume = pluginsdk.ResumeSpec{Mode: "id", SessionID: rid}
	} else {
		resume = pluginsdk.ResumeSpec{Mode: "none"}
	}
	extraArgs = slices.Clone(req.NativeArgs)
	return harness, model, effort, perm, "", "", workDir, resume, extraArgs, nil
}

func effectiveBuiltInVendors(env []string) ([]vendorplugin.Vendor, error) {
	if err := runtimecatalog.CheckNoLegacyCatalog(env); err != nil {
		return nil, err
	}
	opCatalog, err := runtimecatalog.LoadOperatorModelCatalog(env)
	if err != nil {
		return nil, err
	}
	allIDs := vendorplugin.Default.VendorIDs()
	allVendors := make([]vendorplugin.Vendor, 0, len(allIDs))
	for _, id := range allIDs {
		if v, ok := vendorplugin.Default.Lookup(id); ok {
			allVendors = append(allVendors, v)
		}
	}
	return opCatalog.ApplyAll(allVendors)
}

func validateBuiltInVendorSelection(vendorID, canonicalHarness, modelID string, env []string) error {
	vid, err := vendorplugin.NormalizeVendorID(vendorID)
	if err != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, err.Error(), "")
	}
	if _, ok := vendorplugin.Default.Lookup(vid); !ok {
		return pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("unknown built-in vendor %q", vendorID), "")
	}
	effectiveVendors, err := effectiveBuiltInVendors(env)
	if err != nil {
		return err
	}
	var models []vendorplugin.Model
	for _, v := range effectiveVendors {
		if v.ID() == vid {
			models = v.Models()
			break
		}
	}
	sysID, err := agentic.NormalizeSystemID(agentic.CanonicalSystemID(canonicalHarness))
	if err != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleHarness, err.Error(), "")
	}
	if modelID == "" {
		for _, m := range models {
			if slices.Contains(m.Systems, sysID) {
				return nil
			}
		}
		return pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleVendor, fmt.Sprintf("built-in vendor %q has no models compatible with harness %q", vendorID, canonicalHarness), "")
	}
	foundModel := false
	for _, m := range models {
		if string(m.ID) != modelID {
			continue
		}
		foundModel = true
		if slices.Contains(m.Systems, sysID) {
			return nil
		}
	}
	if foundModel {
		return pluginsdk.NewPluginError(pluginsdk.ErrIncompatibleHarness, fmt.Sprintf("built-in vendor %q model %q does not support harness %q", vendorID, modelID, canonicalHarness), "")
	}
	return pluginsdk.NewPluginError(pluginsdk.ErrUnknownModel, fmt.Sprintf("model %q is not owned by bound built-in vendor %q", modelID, vendorID), "")
}

func isBuiltInCatalogModelForHarness(canonicalHarness, modelID string, env []string) (bool, error) {
	sysID, err := agentic.NormalizeSystemID(agentic.CanonicalSystemID(canonicalHarness))
	if err != nil {
		return false, nil
	}
	effectiveVendors, err := effectiveBuiltInVendors(env)
	if err != nil {
		return false, err
	}
	for _, v := range effectiveVendors {
		for _, m := range v.Models() {
			if string(m.ID) == modelID && slices.Contains(m.Systems, sysID) {
				return true, nil
			}
		}
	}
	for _, decl := range vendorplugin.Default.RuntimeDeclarations() {
		for _, m := range decl.Models {
			if string(m.ID) == modelID && slices.Contains(m.Systems, sysID) {
				return true, nil
			}
		}
	}
	return false, nil
}

func findModelSpec(m *pluginsdk.VendorManifestResult, modelID, harness string) *pluginsdk.VendorModelSpec {
	for i := range m.Models {
		mod := &m.Models[i]
		if mod.ID != modelID {
			continue
		}
		if len(mod.CompatibleHarnesses) > 0 && !containsString(mod.CompatibleHarnesses, harness) {
			return nil
		}
		return mod
	}
	return nil
}

func validateExternalEffort(mod *pluginsdk.VendorModelSpec, effort string) error {
	switch mod.EffortSupport {
	case pluginsdk.EffortSupportNone:
		if effort != "" {
			return pluginsdk.NewPluginError(pluginsdk.ErrEffortInvalid, fmt.Sprintf("model %q does not accept effort %q", mod.ID, effort), "")
		}
	case pluginsdk.EffortSupportRequired:
		if effort == "" {
			return pluginsdk.NewPluginError(pluginsdk.ErrEffortInvalid, fmt.Sprintf("model %q requires effort (%v)", mod.ID, mod.EffortVocabulary), "")
		}
		if !containsString(mod.EffortVocabulary, effort) {
			return pluginsdk.NewPluginError(pluginsdk.ErrEffortInvalid, fmt.Sprintf("effort %q not in model %q vocabulary %v", effort, mod.ID, mod.EffortVocabulary), "")
		}
	case pluginsdk.EffortSupportOptional:
		if effort != "" && !containsString(mod.EffortVocabulary, effort) {
			return pluginsdk.NewPluginError(pluginsdk.ErrEffortInvalid, fmt.Sprintf("effort %q not in model %q vocabulary %v", effort, mod.ID, mod.EffortVocabulary), "")
		}
	}
	return nil
}
