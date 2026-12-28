package runtimeusage

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/relux-works/curator-runtime-go/internal/provideridentity"
	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/agy"
	"github.com/relux-works/curator-runtime-go/pkg/extplugin"
	"github.com/relux-works/curator-runtime-go/pkg/harnessapi"
	"github.com/relux-works/curator-runtime-go/pkg/harnessregistry"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"github.com/relux-works/curator-runtime-go/pkg/providerquota"
	"github.com/relux-works/curator-runtime-go/pkg/vendorplugin"
)

type targetKind int

const (
	targetBuiltinReader targetKind = iota
	targetPluginVendor
	targetStaticRow
)

type usageTarget struct {
	id              string
	kind            targetKind
	origin          string
	vendor          string
	harness         string
	runtime         string
	requiredHarness string // non-empty when harness-scoped external vendor authorization applies
	decl            vendorplugin.RuntimeDeclaration
	sys             agentic.System
	staticRow       ProviderUsage
}

// Run executes live read-only provider quota inspection under a command-wide
// shared deadline, immutable ProtectedRoots, bounded concurrent fan-out, and
// triple-layer privacy auditing (SPEC-006). It returns the validated report
// alongside expanded forwarded secret variants strictly for post-transform
// table cell auditing.
func Run(ctx context.Context, opts Options) (UsageReport, []string, error) {
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < MinTimeout || timeout > MaxTimeout {
		return UsageReport{}, nil, &PreProbeError{
			Code:     "invalid_flags",
			Message:  StaticCLIErrorMessage("invalid_flags"),
			ExitCode: 2,
		}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	// Establish the command-wide deadline AND shared absolute teardown ceiling
	// immediately at entry: reserve 250ms before hardDeadline for bounded
	// scratch cleanup, worker unwinding (bounded at hardDeadline - 100ms), and
	// deterministic report finalization (SPEC-006 CR-USAGE-006).
	const (
		finalizationReserve = 250 * time.Millisecond
		wgFinalizationSlack = 100 * time.Millisecond
	)
	aggStart := time.Now()
	hardDeadline := aggStart.Add(timeout + teardownGrace)
	absTeardownDeadline := hardDeadline.Add(-finalizationReserve)
	if minDL := aggStart.Add(timeout); absTeardownDeadline.Before(minDL) {
		absTeardownDeadline = minDL
	}
	wgWaitDeadline := hardDeadline.Add(-wgFinalizationSlack)
	if wgWaitDeadline.Before(absTeardownDeadline) {
		wgWaitDeadline = absTeardownDeadline
	}
	aggCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if aggCtx.Err() != nil {
		return UsageReport{}, nil, &PreProbeError{
			Code:     "config_unavailable",
			Message:  StaticCLIErrorMessage("config_unavailable"),
			ExitCode: 1,
		}
	}

	callerEnv := opts.Env
	if callerEnv == nil {
		callerEnv = os.Environ()
	}
	curatorHome := strings.TrimSpace(opts.CuratorHome)
	if curatorHome == "" {
		curatorHome = extplugin.DefaultCuratorHome(callerEnv)
	}

	// Build immutable physical+lexical ProtectedRoots BEFORE B10 config load or any exec.
	roots, err := BuildProtectedRootsContext(aggCtx, callerEnv, curatorHome)
	if err != nil {
		if aggCtx.Err() != nil {
			return UsageReport{}, nil, &PreProbeError{
				Code:     "config_unavailable",
				Message:  StaticCLIErrorMessage("config_unavailable"),
				ExitCode: 1,
			}
		}
		return UsageReport{}, nil, &PreProbeError{
			Code:     "protected_root",
			Message:  StaticCLIErrorMessage("protected_root"),
			ExitCode: 1,
		}
	}

	sysCfgPath := strings.TrimSpace(opts.SystemConfigPath)
	if sysCfgPath == "" {
		sysCfgPath = extplugin.DefaultSystemConfigPath
	}
	// Resolve the effective scratch parent ONCE from callerEnv (falling back to
	// os.TempDir()) and validate it BEFORE B10 and before creating any scratch dir.
	scratchParent := resolveEffectiveScratchParent(callerEnv)

	// Resolve physical symlink-free targets for curatorHome and sysCfgPath ONCE
	// so B10 registry loading and staging operate on the exact verified physical
	// paths (preventing raw-vs-cleaned divergence across platform aliases like /tmp).
	physCuratorHome := ""
	if curatorHome != "" {
		rawCurAbs, rerr := toRawAbsPath(curatorHome)
		if rerr != nil {
			return UsageReport{}, nil, &PreProbeError{
				Code:     "protected_root",
				Message:  StaticCLIErrorMessage("protected_root"),
				ExitCode: 1,
			}
		}
		physCuratorHome, err = resolvePathPhysicalNoOpen(rawCurAbs)
		if err != nil {
			return UsageReport{}, nil, &PreProbeError{
				Code:     "protected_root",
				Message:  StaticCLIErrorMessage("protected_root"),
				ExitCode: 1,
			}
		}
	}
	rawSysAbs, rerr := toRawAbsPath(sysCfgPath)
	if rerr != nil {
		return UsageReport{}, nil, &PreProbeError{
			Code:     "protected_root",
			Message:  StaticCLIErrorMessage("protected_root"),
			ExitCode: 1,
		}
	}
	physSysCfgPath, err := resolvePathPhysicalNoOpen(rawSysAbs)
	if err != nil {
		return UsageReport{}, nil, &PreProbeError{
			Code:     "protected_root",
			Message:  StaticCLIErrorMessage("protected_root"),
			ExitCode: 1,
		}
	}

	// Refuse config dirs, actual B10 config files (user config.json + system
	// config leaf), staging dir, or effective scratch parent colliding with any
	// harness root (under both raw and physical paths).
	checkPaths := []string{
		curatorHome,
		joinRawPath(curatorHome, ".plugin-exec"),
		physCuratorHome,
		joinRawPath(physCuratorHome, ".plugin-exec"),
		sysCfgPath,
		physSysCfgPath,
		scratchParent,
	}
	if curatorHome != "" {
		checkPaths = append(checkPaths,
			joinRawPath(curatorHome, "config.json"),
			joinRawPath(physCuratorHome, "config.json"),
		)
	}
	for _, checkPath := range checkPaths {
		if aggCtx.Err() != nil {
			return UsageReport{}, nil, &PreProbeError{
				Code:     "config_unavailable",
				Message:  StaticCLIErrorMessage("config_unavailable"),
				ExitCode: 1,
			}
		}
		if checkPath == "" {
			continue
		}
		collides, cerr := roots.CollidesWithHarnessRoot(checkPath)
		if cerr != nil || collides {
			return UsageReport{}, nil, &PreProbeError{
				Code:     "protected_root",
				Message:  StaticCLIErrorMessage("protected_root"),
				ExitCode: 1,
			}
		}
	}

	reg, err := extplugin.LoadEffectiveRegistryContext(aggCtx, physCuratorHome, physSysCfgPath)
	if err != nil {
		code := "config_unavailable"
		if pe, ok := extplugin.AsPluginError(err); ok && pe != nil && pe.Code != "" {
			code = pe.Code
		}
		return UsageReport{}, nil, &PreProbeError{
			Code:     code,
			Message:  StaticCLIErrorMessage(code),
			ExitCode: 1,
		}
	}
	if aggCtx.Err() != nil {
		return UsageReport{}, nil, &PreProbeError{
			Code:     "config_unavailable",
			Message:  StaticCLIErrorMessage("config_unavailable"),
			ExitCode: 1,
		}
	}

	targets, preErr := resolveTargets(reg, opts.Vendor, opts.Harness)
	if preErr != nil {
		return UsageReport{}, nil, preErr
	}
	if aggCtx.Err() != nil {
		return UsageReport{}, nil, &PreProbeError{
			Code:     "config_unavailable",
			Message:  StaticCLIErrorMessage("config_unavailable"),
			ExitCode: 1,
		}
	}

	// Sort targets deterministically by id for deterministic admission order.
	slices.SortFunc(targets, func(a, b usageTarget) int {
		return strings.Compare(a.id, b.id)
	})

	denied := ExtractDeniedPointerKeys(callerEnv)
	configuredCredKeys := collectConfiguredCredentialKeys(reg)
	pluginBaseEnv := BuildPluginUsageBaseEnv(callerEnv, denied, configuredCredKeys)

	var resultsMu sync.Mutex
	results := make([]ProviderUsage, len(targets))
	completedSlots := make([]bool, len(targets))
	setSlot := func(idx int, row ProviderUsage) {
		resultsMu.Lock()
		results[idx] = row
		completedSlots[idx] = true
		resultsMu.Unlock()
	}
	var secretsMu sync.Mutex
	var allForwardedSecrets []string
	recordSecrets := func(vals []string) {
		if len(vals) == 0 {
			return
		}
		secretsMu.Lock()
		allForwardedSecrets = append(allForwardedSecrets, vals...)
		secretsMu.Unlock()
	}

	sem := make(chan struct{}, MaxConcurrentProbes)
	var wg sync.WaitGroup

	for i, t := range targets {
		if t.kind == targetStaticRow {
			setSlot(i, t.staticRow)
			continue
		}
		// Check command-wide deadline before queuing.
		if aggCtx.Err() != nil {
			setSlot(i, timeoutRow(t))
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-aggCtx.Done():
			setSlot(i, timeoutRow(t))
			continue
		}
		// Re-check right after semaphore acquisition so expired queued targets never spawn.
		if aggCtx.Err() != nil {
			<-sem
			setSlot(i, timeoutRow(t))
			continue
		}
		wg.Add(1)
		go func(idx int, tgt usageTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			var row ProviderUsage
			switch tgt.kind {
			case targetBuiltinReader:
				row = probeBuiltInTarget(aggCtx, tgt, callerEnv, roots, denied, timeout, scratchParent, absTeardownDeadline, nowFn, opts.execHooks)
			case targetPluginVendor:
				var fwdSecrets []string
				row, fwdSecrets = probeExternalVendorTarget(aggCtx, reg, tgt, pluginBaseEnv, callerEnv, opts.HostAuthPresent, roots, denied, absTeardownDeadline, nowFn)
				recordSecrets(fwdSecrets)
			}
			if opts.execHooks.beforeWorkerReturn != nil {
				opts.execHooks.beforeWorkerReturn()
			}
			setSlot(idx, row)
		}(i, t)
	}

	wgDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(wgDone)
	}()
	if rem := time.Until(wgWaitDeadline); rem > 0 {
		wgTimer := time.NewTimer(rem)
		select {
		case <-wgDone:
			if !wgTimer.Stop() {
				select {
				case <-wgTimer.C:
				default:
				}
			}
		case <-wgTimer.C:
		}
	} else {
		select {
		case <-wgDone:
		default:
		}
	}

	resultsMu.Lock()
	finalProviders := make([]ProviderUsage, len(targets))
	for i, t := range targets {
		if completedSlots[i] {
			finalProviders[i] = results[i]
		} else {
			finalProviders[i] = timeoutRow(t)
		}
	}
	resultsMu.Unlock()
	secretsMu.Lock()
	snapSecrets := slices.Clone(allForwardedSecrets)
	secretsMu.Unlock()

	// Enforce the remaining absolute wall-clock budget through finalization
	// (Options.Now, secret expansion, audit, budget trim, and validation).
	remFin := time.Until(hardDeadline)
	if remFin <= 0 {
		return UsageReport{}, nil, &PreProbeError{
			Code:     "probe_timeout",
			Message:  StaticCLIErrorMessage("probe_timeout"),
			ExitCode: 1,
		}
	}
	type finResult struct {
		rep      UsageReport
		variants []string
		err      error
	}
	finCh := make(chan finResult, 1)
	go func(providers []ProviderUsage, secrets []string) {
		generatedAt := nowFn().UTC()
		genStr, err := formatStrictUTC(generatedAt)
		if err != nil {
			finCh <- finResult{err: &PreProbeError{
				Code:     "config_unavailable",
				Message:  StaticCLIErrorMessage("config_unavailable"),
				ExitCode: 1,
			}}
			return
		}
		genAt, err := parseStrictUTCTimestamp(genStr)
		if err != nil {
			finCh <- finResult{err: &PreProbeError{
				Code:     "config_unavailable",
				Message:  StaticCLIErrorMessage("config_unavailable"),
				ExitCode: 1,
			}}
			return
		}
		secretVariants, hasShortSecret := ExpandSecretVariants(secrets)

		rep := UsageReport{
			Protocol:    ProtocolVersion,
			Provider:    ProviderName,
			Schema:      SchemaV1,
			GeneratedAt: genStr,
			TimeoutMS:   timeout.Milliseconds(),
			Partial:     false,
			Truncated:   false,
			Providers:   providers,
		}

		// Enforce per-row clock skew and exact staleness against the serialized
		// generated_at instant (SPEC-006 CR-USAGE-002 #5).
		for i := range rep.Providers {
			enforceRowClockAndStaleness(&rep.Providers[i], genAt)
		}

		EnforceUsageReportBudget(&rep, func(r *UsageReport) {
			AuditReport(r, secretVariants, hasShortSecret)
		})
		if err := ValidateUsageReport(rep, genAt); err != nil {
			finCh <- finResult{err: &PreProbeError{
				Code:     "config_unavailable",
				Message:  StaticCLIErrorMessage("config_unavailable"),
				ExitCode: 1,
			}}
			return
		}
		finCh <- finResult{rep: rep, variants: secretVariants}
	}(finalProviders, snapSecrets)

	finTimer := time.NewTimer(remFin)
	defer func() {
		if !finTimer.Stop() {
			select {
			case <-finTimer.C:
			default:
			}
		}
	}()
	select {
	case res := <-finCh:
		return res.rep, res.variants, res.err
	case <-finTimer.C:
		return UsageReport{}, nil, &PreProbeError{
			Code:     "probe_timeout",
			Message:  StaticCLIErrorMessage("probe_timeout"),
			ExitCode: 1,
		}
	}
}

func collectConfiguredCredentialKeys(reg *extplugin.EffectiveRegistry) map[string]bool {
	out := map[string]bool{}
	if reg == nil {
		return out
	}
	for _, v := range reg.Plugins.Vendors {
		for _, k := range v.AllowedAuthEnv {
			out[k] = true
		}
	}
	for _, h := range reg.Plugins.Harnesses {
		for _, k := range h.AllowedCredentialTargets {
			out[k] = true
		}
	}
	return out
}

func timeoutRow(t usageTarget) ProviderUsage {
	code := "probe_timeout"
	if t.origin == OriginPlugin {
		code = pluginsdk.ErrPluginTimeout
	}
	return ProviderUsage{
		ID:            t.id,
		Origin:        t.origin,
		Vendor:        t.vendor,
		Harness:       t.harness,
		Runtime:       t.runtime,
		Status:        StatusUnavailable,
		Authenticated: AuthUnknown,
		Stale:         false,
		Windows:       []UsageWindow{},
		ErrorCode:     code,
		Hint:          StaticHintForCode(code),
	}
}

func staticErrorRow(id, origin, vendor, harness, runtimeID, status, code string) ProviderUsage {
	return ProviderUsage{
		ID:            id,
		Origin:        origin,
		Vendor:        vendor,
		Harness:       harness,
		Runtime:       runtimeID,
		Status:        status,
		Authenticated: AuthUnknown,
		Stale:         false,
		Windows:       []UsageWindow{},
		ErrorCode:     code,
		Hint:          StaticHintForCode(code),
	}
}

// resolveTargets implements the complete 4-quadrant target discovery and filter
// matrix (SPEC-006 CR-USAGE-003) using dynamic registry queries only.
func resolveTargets(reg *extplugin.EffectiveRegistry, rawVendor, rawHarness string) ([]usageTarget, *PreProbeError) {
	vFilter := strings.TrimSpace(rawVendor)
	hFilter := strings.TrimSpace(rawHarness)

	// Discover built-in quota-capable runtime declarations dynamically.
	decls := vendorplugin.Default.RuntimeDeclarations()
	builtinReaders := make([]usageTarget, 0, len(decls))
	for _, decl := range decls {
		sys, ok := agentic.Default.Lookup(decl.System)
		if !ok {
			continue
		}
		if _, isReader := sys.(providerquota.Reader); !isReader {
			continue
		}
		canonH := extplugin.CanonicalHarnessKey(string(decl.System))
		builtinReaders = append(builtinReaders, usageTarget{
			id:      string(decl.ID),
			kind:    targetBuiltinReader,
			origin:  OriginBuiltin,
			vendor:  string(decl.Vendor),
			harness: canonH,
			runtime: string(decl.ID),
			decl:    decl,
			sys:     sys,
		})
	}

	// Case 1: Unfiltered — all built-in readers + all enabled external vendor plugins.
	if vFilter == "" && hFilter == "" {
		targets := append([]usageTarget{}, builtinReaders...)
		for vid, entry := range reg.Plugins.Vendors {
			if !entry.IsEnabled() {
				continue
			}
			targets = append(targets, usageTarget{
				id:     vid,
				kind:   targetPluginVendor,
				origin: OriginPlugin,
				vendor: vid,
			})
		}
		return targets, nil
	}

	// Validate --vendor when present.
	var vendorBuiltIn, vendorPlugin bool
	var vendorEntry extplugin.VendorPluginEntry
	if vFilter != "" {
		if vid, err := vendorplugin.NormalizeVendorID(vFilter); err == nil {
			if _, ok := vendorplugin.Default.Lookup(vid); ok {
				vFilter = string(vid)
				vendorBuiltIn = true
			}
		}
		if !vendorBuiltIn {
			if entry, ok := reg.Plugins.Vendors[vFilter]; ok {
				vendorPlugin = true
				vendorEntry = entry
			}
		}
		if !vendorBuiltIn && !vendorPlugin {
			return nil, &PreProbeError{Code: "unknown_vendor", Message: StaticCLIErrorMessage("unknown_vendor"), ExitCode: 1}
		}
	}

	// Validate --harness when present.
	var canonH string
	var harnessBuiltIn, harnessPlugin bool
	var harnessEntry extplugin.HarnessPluginEntry
	if hFilter != "" {
		canonH = extplugin.CanonicalHarnessKey(hFilter)
		if extplugin.IsBuiltInHarness(canonH) {
			harnessBuiltIn = true
		} else if entry, ok := reg.Plugins.Harnesses[canonH]; ok {
			harnessPlugin = true
			harnessEntry = entry
		} else {
			return nil, &PreProbeError{Code: "unknown_harness", Message: StaticCLIErrorMessage("unknown_harness"), ExitCode: 1}
		}
	}

	// Case 2: Vendor-only.
	if vFilter != "" && hFilter == "" {
		if vendorBuiltIn {
			matched := make([]usageTarget, 0, 2)
			for _, t := range builtinReaders {
				if t.vendor == vFilter {
					matched = append(matched, t)
				}
			}
			if len(matched) > 0 {
				return matched, nil
			}
			return []usageTarget{{
				id:        vFilter,
				kind:      targetStaticRow,
				staticRow: staticErrorRow(vFilter, OriginBuiltin, vFilter, "", "", StatusUnsupported, "usage_unsupported"),
			}}, nil
		}
		// External vendor plugin.
		if !vendorEntry.IsEnabled() {
			return []usageTarget{{
				id:        vFilter,
				kind:      targetStaticRow,
				staticRow: staticErrorRow(vFilter, OriginPlugin, vFilter, "", "", StatusUnavailable, pluginsdk.ErrPluginDisabled),
			}}, nil
		}
		return []usageTarget{{
			id:     vFilter,
			kind:   targetPluginVendor,
			origin: OriginPlugin,
			vendor: vFilter,
		}}, nil
	}

	// Case 3: Harness-only.
	if vFilter == "" && hFilter != "" {
		if harnessPlugin && !harnessEntry.IsEnabled() {
			return []usageTarget{{
				id:        canonH,
				kind:      targetStaticRow,
				staticRow: staticErrorRow(canonH, OriginPlugin, "", canonH, "", StatusUnavailable, pluginsdk.ErrPluginDisabled),
			}}, nil
		}
		targets := make([]usageTarget, 0, 4)
		if harnessBuiltIn {
			for _, t := range builtinReaders {
				if t.harness == canonH {
					targets = append(targets, t)
				}
			}
		}
		boundPluginVendors := boundExternalVendorIDs(reg, canonH)
		for _, vid := range boundPluginVendors {
			vEntry := reg.Plugins.Vendors[vid]
			if !vEntry.IsEnabled() {
				targets = append(targets, usageTarget{
					id:        vid,
					kind:      targetStaticRow,
					staticRow: staticErrorRow(vid, OriginPlugin, vid, canonH, "", StatusUnavailable, pluginsdk.ErrPluginDisabled),
				})
				continue
			}
			// Reciprocal static allowlist precedence: incompatible_harness > incompatible_vendor.
			if len(vEntry.AllowedHarnesses) > 0 && !containsCanonicalHarness(vEntry.AllowedHarnesses, canonH) {
				targets = append(targets, usageTarget{
					id:        vid,
					kind:      targetStaticRow,
					staticRow: staticErrorRow(vid, OriginPlugin, vid, canonH, "", StatusError, pluginsdk.ErrIncompatibleHarness),
				})
				continue
			}
			if harnessPlugin && len(harnessEntry.AllowedVendors) > 0 && !slices.Contains(harnessEntry.AllowedVendors, vid) {
				targets = append(targets, usageTarget{
					id:        vid,
					kind:      targetStaticRow,
					staticRow: staticErrorRow(vid, OriginPlugin, vid, canonH, "", StatusError, pluginsdk.ErrIncompatibleVendor),
				})
				continue
			}
			targets = append(targets, usageTarget{
				id:              vid,
				kind:            targetPluginVendor,
				origin:          OriginPlugin,
				vendor:          vid,
				harness:         canonH,
				requiredHarness: canonH,
			})
		}
		if len(targets) == 0 {
			origin := OriginBuiltin
			if harnessPlugin {
				origin = OriginPlugin
			}
			targets = append(targets, usageTarget{
				id:        canonH,
				kind:      targetStaticRow,
				staticRow: staticErrorRow(canonH, origin, "", canonH, "", StatusUnsupported, "usage_unsupported"),
			})
		}
		return targets, nil
	}

	// Case 4: Combined (--vendor <v> --harness <h>).
	switch {
	case vendorBuiltIn && harnessBuiltIn:
		// Q1: Exact built-in RuntimeDeclaration binding required for live quota probe.
		for _, t := range builtinReaders {
			if t.vendor == vFilter && t.harness == canonH {
				return []usageTarget{t}, nil
			}
		}
		// Non-reader RuntimeDeclaration match?
		for _, decl := range decls {
			if string(decl.Vendor) == vFilter && extplugin.CanonicalHarnessKey(string(decl.System)) == canonH {
				return []usageTarget{{
					id:        string(decl.ID),
					kind:      targetStaticRow,
					staticRow: staticErrorRow(string(decl.ID), OriginBuiltin, vFilter, canonH, string(decl.ID), StatusUnsupported, "usage_unsupported"),
				}}, nil
			}
		}
		// Model-only transport pair (e.g. alibaba driven by codex) -> unsupported, NEVER probe another vendor!
		if builtInVendorHasModelForHarness(vFilter, canonH) {
			return []usageTarget{{
				id:        canonH,
				kind:      targetStaticRow,
				staticRow: staticErrorRow(canonH, OriginBuiltin, vFilter, canonH, "", StatusUnsupported, "usage_unsupported"),
			}}, nil
		}
		return nil, &PreProbeError{Code: "incompatible_filter", Message: StaticCLIErrorMessage("incompatible_filter"), ExitCode: 1}

	case vendorPlugin && harnessBuiltIn:
		// Q2
		if !vendorEntry.IsEnabled() {
			return []usageTarget{{
				id:        vFilter,
				kind:      targetStaticRow,
				staticRow: staticErrorRow(vFilter, OriginPlugin, vFilter, canonH, "", StatusUnavailable, pluginsdk.ErrPluginDisabled),
			}}, nil
		}
		if len(vendorEntry.AllowedHarnesses) > 0 && !containsCanonicalHarness(vendorEntry.AllowedHarnesses, canonH) {
			return nil, &PreProbeError{Code: pluginsdk.ErrIncompatibleHarness, Message: StaticCLIErrorMessage(pluginsdk.ErrIncompatibleHarness), ExitCode: 1}
		}
		return []usageTarget{{
			id:              vFilter,
			kind:            targetPluginVendor,
			origin:          OriginPlugin,
			vendor:          vFilter,
			harness:         canonH,
			requiredHarness: canonH,
		}}, nil

	case vendorBuiltIn && harnessPlugin:
		// Q3
		if !harnessEntry.IsEnabled() {
			return []usageTarget{{
				id:        canonH,
				kind:      targetStaticRow,
				staticRow: staticErrorRow(canonH, OriginPlugin, vFilter, canonH, "", StatusUnavailable, pluginsdk.ErrPluginDisabled),
			}}, nil
		}
		if len(harnessEntry.AllowedVendors) > 0 && !slices.Contains(harnessEntry.AllowedVendors, vFilter) {
			return nil, &PreProbeError{Code: pluginsdk.ErrIncompatibleVendor, Message: StaticCLIErrorMessage(pluginsdk.ErrIncompatibleVendor), ExitCode: 1}
		}
		return []usageTarget{{
			id:        canonH,
			kind:      targetStaticRow,
			staticRow: staticErrorRow(canonH, OriginPlugin, vFilter, canonH, "", StatusUnsupported, "usage_unsupported"),
		}}, nil

	default:
		// Q4: external vendor x external harness.
		if !vendorEntry.IsEnabled() {
			return []usageTarget{{
				id:        vFilter,
				kind:      targetStaticRow,
				staticRow: staticErrorRow(vFilter, OriginPlugin, vFilter, canonH, "", StatusUnavailable, pluginsdk.ErrPluginDisabled),
			}}, nil
		}
		if !harnessEntry.IsEnabled() {
			return []usageTarget{{
				id:        canonH,
				kind:      targetStaticRow,
				staticRow: staticErrorRow(canonH, OriginPlugin, vFilter, canonH, "", StatusUnavailable, pluginsdk.ErrPluginDisabled),
			}}, nil
		}
		if len(vendorEntry.AllowedHarnesses) > 0 && !containsCanonicalHarness(vendorEntry.AllowedHarnesses, canonH) {
			return nil, &PreProbeError{Code: pluginsdk.ErrIncompatibleHarness, Message: StaticCLIErrorMessage(pluginsdk.ErrIncompatibleHarness), ExitCode: 1}
		}
		if len(harnessEntry.AllowedVendors) > 0 && !slices.Contains(harnessEntry.AllowedVendors, vFilter) {
			return nil, &PreProbeError{Code: pluginsdk.ErrIncompatibleVendor, Message: StaticCLIErrorMessage(pluginsdk.ErrIncompatibleVendor), ExitCode: 1}
		}
		return []usageTarget{{
			id:              vFilter,
			kind:            targetPluginVendor,
			origin:          OriginPlugin,
			vendor:          vFilter,
			harness:         canonH,
			requiredHarness: canonH,
		}}, nil
	}
}

func boundExternalVendorIDs(reg *extplugin.EffectiveRegistry, canonH string) []string {
	b, ok := reg.Plugins.Bindings[canonH]
	if !ok {
		return nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, 1+len(b.ModelVendors))
	add := func(vid string) {
		if vid == "" {
			return
		}
		if _, exists := reg.Plugins.Vendors[vid]; !exists {
			return
		}
		if _, dup := seen[vid]; dup {
			return
		}
		seen[vid] = struct{}{}
		out = append(out, vid)
	}
	add(b.DefaultVendor)
	for _, vid := range b.ModelVendors {
		add(vid)
	}
	slices.Sort(out)
	return out
}

func containsCanonicalHarness(list []string, canonTarget string) bool {
	for _, h := range list {
		if extplugin.CanonicalHarnessKey(h) == canonTarget {
			return true
		}
	}
	return false
}

func builtInVendorHasModelForHarness(vendorID, canonH string) bool {
	vid, err := vendorplugin.NormalizeVendorID(vendorID)
	if err != nil {
		return false
	}
	v, ok := vendorplugin.Default.Lookup(vid)
	if !ok {
		return false
	}
	sysID, err := harnessregistry.ResolveSystemID(harnessapi.ID(canonH))
	if err != nil {
		return false
	}
	for _, m := range v.Models() {
		if m.DrivenBy(sysID) {
			return true
		}
	}
	return false
}

func probeBuiltInTarget(
	ctx context.Context,
	t usageTarget,
	callerEnv []string,
	roots *ProtectedRoots,
	denied map[string]bool,
	timeout time.Duration,
	scratchParent string,
	teardownDeadline time.Time,
	nowFn func() time.Time,
	hooks execHooks,
) ProviderUsage {
	if ctx.Err() != nil {
		return timeoutRow(t)
	}
	readAt := nowFn().UTC()

	identity, err := resolveIdentityFromEnv(t.runtime, t.sys, callerEnv, roots)
	if err != nil {
		status, code := MapBuiltInRefusal(err.Error())
		return staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, status, code)
	}
	canonicalHome := ""
	if identity != nil {
		canonicalHome = identity.Home
	}
	binEnv, allPathProtected := BuildBinaryResolutionEnvChecked(t.sys, callerEnv, roots)
	if allPathProtected {
		return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "protected_root"), identity)
	}
	childEnv := BuildChildEnv(t.sys, callerEnv, canonicalHome, roots, denied)

	sys := t.sys
	var expectedID *fileIdentity
	if agySys, isAgy := t.sys.(*agy.System); isAgy {
		preflighted, id0, perr := preflightAgy(ctx, agySys, binEnv, childEnv, roots, scratchParent, teardownDeadline, hooks)
		if perr != nil {
			status, code := MapBuiltInRefusal(providerquota.Reason(perr))
			return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, status, code), identity)
		}
		sys = preflighted
		expectedID = id0
	}

	req := providerquota.Request{
		Context: providerquota.ParseContext{
			Runtime:     t.runtime,
			Broker:      t.vendor,
			Identity:    identity,
			ReadAt:      readAt,
			RetrievedAt: readAt,
		},
		Env:            binEnv,
		Basis:          "no_quota_reader_declared",
		ForbiddenRoots: roots.AllForBinary(),
	}
	execObj, staticRec, err := prepareQuotaExec(sys, req, roots, childEnv, expectedID)
	if err != nil {
		status, code := MapBuiltInRefusal(providerquota.Reason(err))
		return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, status, code), identity)
	}
	if execObj == nil {
		if staticRec != nil {
			return projectBuiltInRecord(t, *staticRec, identity, nowFn().UTC())
		}
		return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusUnsupported, "usage_unsupported"), identity)
	}

	outcome := executeQuotaPlan(ctx, execObj, timeout, scratchParent, teardownDeadline, hooks)
	retrievedAt := nowFn().UTC()
	parseCtx := providerquota.ParseContext{
		Runtime:     t.runtime,
		Broker:      t.vendor,
		Identity:    identity,
		ReadAt:      readAt,
		RetrievedAt: retrievedAt,
	}

	if outcome.refusal != "" {
		// Preserve exact refusal precedence (SPEC-006 §3): spontaneous nonzero
		// RPC exit remains exec_failed; early 401 classification is reserved for
		// id=1 abort (handled in outcome.id1Aborted below).
		status, code := MapBuiltInRefusal(outcome.refusal)
		return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, status, code), identity)
	}

	if outcome.id1Aborted {
		if err := checkBoundedQuotaJSON(outcome.stdout, true); err != nil {
			return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "payload_invalid"), identity)
		}
		rec, perr := execObj.plan.Parse(outcome.stdout, parseCtx)
		reason := "rpc_error"
		if perr != nil {
			reason = providerquota.Reason(perr)
		}
		status, code := MapBuiltInRefusal(reason)
		row := staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, status, code)
		if rec.Authenticated == providerquota.AuthNo || code == "unauthenticated" {
			row.Authenticated = AuthNo
		}
		return withIdentityMeta(row, identity)
	}

	if !outcome.completed {
		// Single-shot non-zero exit: NEVER returns StatusOK; classify structured refusal if present.
		if len(outcome.stdout) > 0 && checkBoundedQuotaJSON(outcome.stdout, false) == nil {
			if rec, perr := execObj.plan.Parse(outcome.stdout, parseCtx); perr != nil {
				reason := providerquota.Reason(perr)
				if reason != "payload_invalid" && reason != "response_missing" {
					status, code := MapBuiltInRefusal(reason)
					row := staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, status, code)
					if rec.Authenticated == providerquota.AuthNo || code == "unauthenticated" {
						row.Authenticated = AuthNo
					}
					return withIdentityMeta(row, identity)
				}
			}
		}
		return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusUnavailable, "exec_failed"), identity)
	}

	if err := checkBoundedQuotaJSON(outcome.stdout, execObj.plan.HoldStdinOpen); err != nil {
		return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "payload_invalid"), identity)
	}
	rec, err := execObj.plan.Parse(outcome.stdout, parseCtx)
	if err != nil {
		reason := providerquota.Reason(err)
		status, code := MapBuiltInRefusal(reason)
		row := staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, status, code)
		if rec.Authenticated == providerquota.AuthNo || code == "unauthenticated" {
			row.Authenticated = AuthNo
		}
		return withIdentityMeta(row, identity)
	}
	return projectBuiltInRecord(t, rec, identity, retrievedAt)
}

func withIdentityMeta(row ProviderUsage, identity *provideridentity.Identity) ProviderUsage {
	if identity != nil {
		if accountKeyRe.MatchString(identity.Key) {
			row.Account = identity.Key
		}
		row.HomeDisplay = SafeHomeDisplay(identity.HomeDisplay)
	}
	return row
}

func projectBuiltInRecord(t usageTarget, rec providerquota.QuotaRecord, identity *provideridentity.Identity, retrievedAt time.Time) ProviderUsage {
	proj := rec.RouterProjection()
	if proj.State == providerquota.NotSupported {
		return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusUnsupported, "usage_unsupported"), identity)
	}
	if proj.State == providerquota.Unavailable {
		reason := "read_failure"
		if len(proj.Failures) > 0 && proj.Failures[len(proj.Failures)-1].Reason != "" {
			reason = proj.Failures[len(proj.Failures)-1].Reason
		}
		status, code := MapBuiltInRefusal(reason)
		row := staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, status, code)
		if proj.Authenticated == providerquota.AuthNo || code == "unauthenticated" {
			row.Authenticated = AuthNo
		}
		return withIdentityMeta(row, identity)
	}

	// Enforce independent string length limits (fail closed payload_invalid).
	if utf8.RuneCountInString(proj.Plan) > 64 || utf8.RuneCountInString(proj.Source) > 64 {
		return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "payload_invalid"), identity)
	}

	auth := AuthUnknown
	switch proj.Authenticated {
	case providerquota.AuthYes:
		auth = AuthYes
	case providerquota.AuthNo:
		auth = AuthNo
	}

	windows := make([]UsageWindow, 0, len(proj.Windows))
	for _, w := range proj.Windows {
		if w.ID == "" ||
			utf8.RuneCountInString(w.ID) > 64 ||
			utf8.RuneCountInString(w.Kind) > 64 ||
			utf8.RuneCountInString(w.Label) > 128 ||
			utf8.RuneCountInString(w.Scope) > 128 ||
			utf8.RuneCountInString(w.Word) > 32 {
			return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "payload_invalid"), identity)
		}
		uw := UsageWindow{
			ID:            w.ID,
			Kind:          w.Kind,
			Label:         w.Label,
			Pool:          w.Scope,
			WindowLabel:   w.Word,
			WindowMinutes: w.Minutes,
		}
		if w.UsedPercent != nil {
			v := *w.UsedPercent
			uw.UsedPct = &v
		}
		if w.RemainingPercent != nil && (w.UsedPercent == nil || *w.UsedPercent <= 100) {
			v := *w.RemainingPercent
			uw.RemainingPct = &v
		}
		if w.ResetsAt != nil {
			s, err := formatStrictUTC(*w.ResetsAt)
			if err != nil {
				return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "payload_invalid"), identity)
			}
			uw.ResetAt = s
		}
		if w.ObservedAt != nil {
			s, err := formatStrictUTC(*w.ObservedAt)
			if err != nil {
				return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "payload_invalid"), identity)
			}
			uw.ObservedAt = s
		}
		windows = append(windows, uw)
	}

	var credits *UsageCredits
	if proj.Credits != nil {
		if proj.Credits.Unit == "" || utf8.RuneCountInString(proj.Credits.Unit) > 32 {
			return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "payload_invalid"), identity)
		}
		credits = &UsageCredits{
			Balance:   proj.Credits.Balance,
			Unit:      proj.Credits.Unit,
			Unlimited: proj.Credits.Unlimited,
		}
	}

	ttl := proj.TTLS
	if ttl < 1 || ttl > 86400 {
		ttl = providerquota.DefaultTTLS
	}

	obsStr := ""
	if proj.ObservedAt != nil {
		s, err := formatStrictUTC(*proj.ObservedAt)
		if err != nil {
			return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "payload_invalid"), identity)
		}
		obsStr = s
	}
	retAt := retrievedAt
	if !proj.RetrievedAt.IsZero() {
		retAt = proj.RetrievedAt
	}
	retStr, err := formatStrictUTC(retAt)
	if err != nil {
		return withIdentityMeta(staticErrorRow(t.id, t.origin, t.vendor, t.harness, t.runtime, StatusError, "payload_invalid"), identity)
	}

	account := ""
	if accountKeyRe.MatchString(proj.Identity) {
		account = proj.Identity
	}
	homeDisp := ""
	if identity != nil {
		homeDisp = SafeHomeDisplay(identity.HomeDisplay)
	}

	row := ProviderUsage{
		ID:            t.id,
		Origin:        t.origin,
		Vendor:        t.vendor,
		Harness:       t.harness,
		Runtime:       t.runtime,
		Account:       account,
		HomeDisplay:   homeDisp,
		Status:        StatusOK,
		Authenticated: auth,
		Plan:          proj.Plan,
		Source:        proj.Source,
		Stale:         proj.State == providerquota.LastObserved,
		ObservedAt:    obsStr,
		RetrievedAt:   retStr,
		TTLS:          ttl,
		Windows:       windows,
		Credits:       credits,
	}
	AuditProviderUsage(&row, nil, false)
	return row
}

func enforceRowClockAndStaleness(p *ProviderUsage, generatedAt time.Time) {
	if p == nil || p.Status != StatusOK {
		return
	}
	limit := generatedAt.Add(providerquota.ClockTolerance)
	skewed := false
	if p.ObservedAt != "" {
		if obs, err := parseStrictUTCTimestamp(p.ObservedAt); err == nil && obs.After(limit) {
			skewed = true
		}
	}
	if !skewed {
		for _, w := range p.Windows {
			if w.ObservedAt != "" {
				if wObs, err := parseStrictUTCTimestamp(w.ObservedAt); err == nil && wObs.After(limit) {
					skewed = true
					break
				}
			}
		}
	}
	if skewed {
		id, origin, vendor, harness, runtimeID, account, homeDisp := p.ID, p.Origin, p.Vendor, p.Harness, p.Runtime, p.Account, p.HomeDisplay
		*p = staticErrorRow(id, origin, vendor, harness, runtimeID, StatusError, "clock_skew")
		p.Account = account
		p.HomeDisplay = homeDisp
		return
	}
	recomputeStaleness(p, generatedAt)
}

func recomputeStaleness(p *ProviderUsage, generatedAt time.Time) {
	if p == nil || p.Status != StatusOK || p.Stale {
		return
	}
	if p.ObservedAt == "" {
		return
	}
	obs, err := parseStrictUTCTimestamp(p.ObservedAt)
	if err != nil {
		return
	}
	ttl := p.TTLS
	if ttl <= 0 {
		ttl = providerquota.DefaultTTLS
	}
	if generatedAt.Sub(obs) > time.Duration(ttl)*time.Second {
		p.Stale = true
	}
}

func probeExternalVendorTarget(
	ctx context.Context,
	reg *extplugin.EffectiveRegistry,
	t usageTarget,
	pluginBaseEnv []string,
	callerEnv []string,
	hostAuthPresent map[string]bool,
	roots *ProtectedRoots,
	denied map[string]bool,
	teardownDeadline time.Time,
	nowFn func() time.Time,
) (ProviderUsage, []string) {
	if ctx.Err() != nil {
		return timeoutRow(t), nil
	}
	entry, ok := reg.Plugins.Vendors[t.vendor]
	if !ok {
		return staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", StatusError, pluginsdk.ErrIncompatibleVendor), nil
	}
	if !entry.IsEnabled() {
		return staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", StatusUnavailable, pluginsdk.ErrPluginDisabled), nil
	}
	if roots != nil {
		collides, cerr := roots.CollidesWithHarnessRoot(entry.Binary)
		if cerr != nil || collides {
			return staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", StatusError, "protected_root"), nil
		}
	}

	manifest, merr := reg.CallVendorManifestForUsageWithDeadline(ctx, t.vendor, pluginBaseEnv, teardownDeadline)
	if merr != nil {
		status, code := MapPluginError(merr)
		return staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", status, code), nil
	}

	// Post-manifest harness compatibility gate BEFORE any credential-bearing usage call.
	if t.requiredHarness != "" && !containsCanonicalHarness(manifest.CompatibleHarnesses, t.requiredHarness) {
		return staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", StatusError, pluginsdk.ErrIncompatibleHarness), nil
	}
	if !manifest.SupportsUsage {
		return staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", StatusUnsupported, pluginsdk.ErrUsageUnsupported), nil
	}

	callRes, uerr := reg.CallVendorUsage(ctx, t.vendor, &manifest, extplugin.UsageInvocation{
		BaseEnv:          pluginBaseEnv,
		HostEnv:          callerEnv,
		HostAuthPresent:  hostAuthPresent,
		DeniedEnvKeys:    denied,
		TeardownDeadline: teardownDeadline,
	})
	if uerr != nil {
		status, code := MapPluginError(uerr)
		// Preserve callRes.ForwardedSecrets on failure so the report-wide privacy
		// audit still withholds summaries / redacts secrets across sibling rows!
		return staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", status, code), callRes.ForwardedSecrets
	}

	retrievedAt := nowFn().UTC()
	if !callRes.Result.Supported {
		// supported:false discards any summary and projects strictly as unsupported.
		row := staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", StatusUnsupported, pluginsdk.ErrUsageUnsupported)
		row.Source = "vendor-plugin"
		return row, callRes.ForwardedSecrets
	}

	resetUTC := ""
	if callRes.Result.ResetAt != "" {
		norm, err := normalizeRFC3339UTC(callRes.Result.ResetAt)
		if err != nil {
			return staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", StatusError, pluginsdk.ErrPluginInvalidResponse), callRes.ForwardedSecrets
		}
		resetUTC = norm
	}

	windows := []UsageWindow{}
	if callRes.Result.RemainingFraction != nil {
		rem := (*callRes.Result.RemainingFraction) * 100.0
		used := 100.0 - rem
		windows = append(windows, UsageWindow{
			ID:           "default",
			Label:        "Quota",
			RemainingPct: &rem,
			UsedPct:      &used,
			ResetAt:      resetUTC,
		})
	} else if resetUTC != "" {
		windows = append(windows, UsageWindow{
			ID:      "default",
			Label:   "Quota",
			ResetAt: resetUTC,
		})
	}

	retStr, err := formatStrictUTC(retrievedAt)
	if err != nil {
		return staticErrorRow(t.id, OriginPlugin, t.vendor, t.harness, "", StatusError, pluginsdk.ErrPluginInvalidResponse), callRes.ForwardedSecrets
	}
	row := ProviderUsage{
		ID:            t.id,
		Origin:        OriginPlugin,
		Vendor:        t.vendor,
		Harness:       t.harness,
		Status:        StatusOK,
		Authenticated: AuthUnknown, // Presence alone does not prove upstream auth.
		Source:        "vendor-plugin",
		Stale:         false,
		RetrievedAt:   retStr,
		Summary:       callRes.Result.Summary,
		Windows:       windows,
	}
	variants, hasShort := ExpandSecretVariants(callRes.ForwardedSecrets)
	AuditProviderUsage(&row, variants, hasShort)
	return row, callRes.ForwardedSecrets
}
