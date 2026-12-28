package extplugin

import (
	"context"
	"sort"
	"time"

	"github.com/relux-works/curator-runtime-go/pkg/harnessregistry"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"github.com/relux-works/curator-runtime-go/pkg/vendorplugin"
)

const (
	// MaxGuideReportBytes caps the serialized RuntimeGuideReport at 512 KiB
	// so it always remains safely under Curator's 1 MiB provider cap (P1-23).
	MaxGuideReportBytes = 512 * 1024
	// DefaultAggregateProbeTimeoutMS bounds total live probing across all plugins.
	DefaultAggregateProbeTimeoutMS = 15000
	// MaxAggregateProbeTimeoutMS is the hard upper bound for aggregate probing.
	MaxAggregateProbeTimeoutMS = 30000
)

// GuideHarnessRow describes one harness (built-in or plugin) in RuntimeGuideReport.
type GuideHarnessRow struct {
	ID                string                       `json:"id"`
	Origin            string                       `json:"origin"` // "builtin" | "plugin"
	Status            string                       `json:"status"` // "ready" | "degraded" | "unavailable" | "disabled" | "unprobed" | "error"
	DisplayName       string                       `json:"display_name,omitempty"`
	Version           string                       `json:"version,omitempty"`
	Binary            string                       `json:"binary,omitempty"`
	WireProtocols     []string                     `json:"wire_protocols,omitempty"`
	StructuredAdapter *pluginsdk.StructuredAdapter `json:"structured_adapter,omitempty"`
	ErrorCode         string                       `json:"error_code,omitempty"`
	Detail            string                       `json:"detail,omitempty"`
}

// GuideVendorRow describes one vendor (built-in or plugin) in RuntimeGuideReport.
type GuideVendorRow struct {
	ID                  string   `json:"id"`
	Origin              string   `json:"origin"` // "builtin" | "plugin"
	Status              string   `json:"status"` // "ready" | "degraded" | "unavailable" | "disabled" | "unprobed" | "error"
	DisplayName         string   `json:"display_name,omitempty"`
	Version             string   `json:"version,omitempty"`
	WireProtocols       []string `json:"wire_protocols,omitempty"`
	CompatibleHarnesses []string `json:"compatible_harnesses,omitempty"`
	MissingAuthEnv      []string `json:"missing_auth_env,omitempty"`
	ErrorCode           string   `json:"error_code,omitempty"`
	Detail              string   `json:"detail,omitempty"`
}

// GuideBindingRow describes one harness -> vendor binding in RuntimeGuideReport.
type GuideBindingRow struct {
	Harness       string            `json:"harness"`
	DefaultVendor string            `json:"default_vendor,omitempty"`
	ModelVendors  map[string]string `json:"model_vendors,omitempty"`
}

// GuideModelRow describes one model in the merged catalog.
type GuideModelRow struct {
	ID               string   `json:"id"`
	Vendor           string   `json:"vendor"`
	Origin           string   `json:"origin"` // "builtin" | "plugin"
	DisplayName      string   `json:"display_name,omitempty"`
	WireProtocol     string   `json:"wire_protocol,omitempty"`
	Harnesses        []string `json:"harnesses,omitempty"`
	EffortSupport    string   `json:"effort_support,omitempty"`
	EffortVocabulary []string `json:"effort_vocabulary,omitempty"`
	Tiers            []string `json:"tiers,omitempty"`
}

// RuntimeGuideReport is the closed versioned DTO returned by `curator-runtime guide`.
type RuntimeGuideReport struct {
	Protocol      string            `json:"protocol"`
	Provider      string            `json:"provider"`
	SchemaVersion int               `json:"schema_version"`
	Probed        bool              `json:"probed"`
	Truncated     bool              `json:"truncated"`
	Harnesses     []GuideHarnessRow `json:"harnesses"`
	Vendors       []GuideVendorRow  `json:"vendors"`
	Bindings      []GuideBindingRow `json:"bindings"`
	Models        []GuideModelRow   `json:"models"`
}

// BuildGuideReport builds a deterministic, <= 512 KiB merged guide report
// combining built-in registries with registered external plugins under an
// aggregate probe timeout budget, isolating individual plugin failures.
func (r *EffectiveRegistry) BuildGuideReport(
	ctx context.Context,
	probe bool,
	hostAuthPresent map[string]bool,
	aggregateTimeoutMS int,
) RuntimeGuideReport {
	if aggregateTimeoutMS <= 0 {
		aggregateTimeoutMS = DefaultAggregateProbeTimeoutMS
	}
	if aggregateTimeoutMS > MaxAggregateProbeTimeoutMS {
		aggregateTimeoutMS = MaxAggregateProbeTimeoutMS
	}
	budgetCtx, cancel := context.WithTimeout(ctx, time.Duration(aggregateTimeoutMS)*time.Millisecond)
	defer cancel()

	rep := RuntimeGuideReport{
		Protocol:      "runtime-provider/v1",
		Provider:      "curator-runtime",
		SchemaVersion: 1,
		Probed:        probe,
		Harnesses:     []GuideHarnessRow{},
		Vendors:       []GuideVendorRow{},
		Bindings:      []GuideBindingRow{},
		Models:        []GuideModelRow{},
	}

	// 1. Built-in harnesses (derived dynamically from managed-home specs + harnessregistry)
	seenHarness := map[string]bool{}
	for _, ms := range harnessregistry.ManagedHomeSpecs() {
		if seenHarness[ms.ID] {
			continue
		}
		seenHarness[ms.ID] = true
		rep.Harnesses = append(rep.Harnesses, GuideHarnessRow{
			ID:     ms.ID,
			Origin: "builtin",
			Status: "ready",
		})
	}
	for _, id := range harnessregistry.IDs() {
		if seenHarness[string(id)] {
			continue
		}
		seenHarness[string(id)] = true
		rep.Harnesses = append(rep.Harnesses, GuideHarnessRow{
			ID:     string(id),
			Origin: "builtin",
			Status: "ready",
		})
	}

	// 2. External harness plugins
	hIDs := make([]string, 0, len(r.Plugins.Harnesses))
	for id := range r.Plugins.Harnesses {
		hIDs = append(hIDs, id)
	}
	sort.Strings(hIDs)
	for _, id := range hIDs {
		entry := r.Plugins.Harnesses[id]
		if !entry.IsEnabled() {
			rep.Harnesses = append(rep.Harnesses, GuideHarnessRow{
				ID:     id,
				Origin: "plugin",
				Status: "disabled",
			})
			continue
		}
		if !probe {
			rep.Harnesses = append(rep.Harnesses, GuideHarnessRow{
				ID:     id,
				Origin: "plugin",
				Status: "unprobed",
			})
			continue
		}
		if budgetCtx.Err() != nil {
			rep.Harnesses = append(rep.Harnesses, GuideHarnessRow{
				ID:        id,
				Origin:    "plugin",
				Status:    "error",
				ErrorCode: pluginsdk.ErrPluginTimeout,
				Detail:    "aggregate probe timeout exceeded",
			})
			continue
		}
		manifest, merr := r.CallHarnessManifest(budgetCtx, id)
		if merr != nil {
			code, msg := errorCodeAndDetail(merr)
			rep.Harnesses = append(rep.Harnesses, GuideHarnessRow{
				ID:        id,
				Origin:    "plugin",
				Status:    "error",
				ErrorCode: code,
				Detail:    msg,
			})
			continue
		}
		pr, perr := r.CallHarnessProbe(budgetCtx, id)
		if perr != nil {
			code, msg := errorCodeAndDetail(perr)
			rep.Harnesses = append(rep.Harnesses, GuideHarnessRow{
				ID:                id,
				Origin:            "plugin",
				Status:            "error",
				DisplayName:       manifest.DisplayName,
				Version:           manifest.Version,
				WireProtocols:     manifest.SupportedWireProtocols,
				StructuredAdapter: manifest.StructuredAdapter,
				ErrorCode:         code,
				Detail:            msg,
			})
			continue
		}
		rep.Harnesses = append(rep.Harnesses, GuideHarnessRow{
			ID:                id,
			Origin:            "plugin",
			Status:            pr.Status,
			DisplayName:       manifest.DisplayName,
			Version:           manifest.Version,
			Binary:            pr.Binary,
			WireProtocols:     manifest.SupportedWireProtocols,
			StructuredAdapter: manifest.StructuredAdapter,
			Detail:            pluginsdk.SanitizeDiagnostic(pr.Detail, 256),
		})
	}

	// 3. Built-in vendors & models (derived dynamically from vendorplugin.Default)
	for _, vid := range vendorplugin.Default.VendorIDs() {
		v, ok := vendorplugin.Default.Lookup(vid)
		if !ok {
			continue
		}
		var wps []string
		if wp, _, hasMeta := vendorplugin.WireMetadata(v); hasMeta && wp != "" {
			wps = []string{wp}
		}
		rep.Vendors = append(rep.Vendors, GuideVendorRow{
			ID:            string(vid),
			Origin:        "builtin",
			Status:        "ready",
			WireProtocols: wps,
		})
		for _, m := range v.Models() {
			hs := make([]string, 0, len(m.Systems))
			for _, s := range m.Systems {
				hs = append(hs, string(s))
			}
			sort.Strings(hs)
			wp := ""
			if len(wps) > 0 {
				wp = wps[0]
			}
			rep.Models = append(rep.Models, GuideModelRow{
				ID:               string(m.ID),
				Vendor:           string(vid),
				Origin:           "builtin",
				WireProtocol:     wp,
				Harnesses:        hs,
				EffortSupport:    m.Effort.Support.String(),
				EffortVocabulary: append([]string(nil), m.Effort.Vocabulary...),
			})
		}
	}

	// 4. External vendor plugins & models
	vIDs := make([]string, 0, len(r.Plugins.Vendors))
	for id := range r.Plugins.Vendors {
		vIDs = append(vIDs, id)
	}
	sort.Strings(vIDs)
	for _, id := range vIDs {
		entry := r.Plugins.Vendors[id]
		if !entry.IsEnabled() {
			rep.Vendors = append(rep.Vendors, GuideVendorRow{
				ID:     id,
				Origin: "plugin",
				Status: "disabled",
			})
			continue
		}
		if !probe {
			rep.Vendors = append(rep.Vendors, GuideVendorRow{
				ID:     id,
				Origin: "plugin",
				Status: "unprobed",
			})
			continue
		}
		if budgetCtx.Err() != nil {
			rep.Vendors = append(rep.Vendors, GuideVendorRow{
				ID:        id,
				Origin:    "plugin",
				Status:    "error",
				ErrorCode: pluginsdk.ErrPluginTimeout,
				Detail:    "aggregate probe timeout exceeded",
			})
			continue
		}
		manifest, merr := r.CallVendorManifest(budgetCtx, id)
		if merr != nil {
			code, msg := errorCodeAndDetail(merr)
			rep.Vendors = append(rep.Vendors, GuideVendorRow{
				ID:        id,
				Origin:    "plugin",
				Status:    "error",
				ErrorCode: code,
				Detail:    msg,
			})
			continue
		}
		pr, perr := r.CallVendorProbe(budgetCtx, id, &manifest, hostAuthPresent)
		if perr != nil {
			code, msg := errorCodeAndDetail(perr)
			rep.Vendors = append(rep.Vendors, GuideVendorRow{
				ID:                  id,
				Origin:              "plugin",
				Status:              "error",
				DisplayName:         manifest.DisplayName,
				Version:             manifest.Version,
				WireProtocols:       manifest.WireProtocols,
				CompatibleHarnesses: manifest.CompatibleHarnesses,
				ErrorCode:           code,
				Detail:              msg,
			})
		} else {
			rep.Vendors = append(rep.Vendors, GuideVendorRow{
				ID:                  id,
				Origin:              "plugin",
				Status:              pr.Status,
				DisplayName:         manifest.DisplayName,
				Version:             manifest.Version,
				WireProtocols:       manifest.WireProtocols,
				CompatibleHarnesses: manifest.CompatibleHarnesses,
				MissingAuthEnv:      pr.MissingAuthEnv,
				Detail:              pluginsdk.SanitizeDiagnostic(pr.Detail, 256),
			})
		}
		for _, m := range manifest.Models {
			hs := m.CompatibleHarnesses
			if len(hs) == 0 {
				hs = manifest.CompatibleHarnesses
			}
			rep.Models = append(rep.Models, GuideModelRow{
				ID:               m.ID,
				Vendor:           id,
				Origin:           "plugin",
				DisplayName:      m.DisplayName,
				WireProtocol:     m.WireProtocol,
				Harnesses:        append([]string(nil), hs...),
				EffortSupport:    m.EffortSupport,
				EffortVocabulary: append([]string(nil), m.EffortVocabulary...),
				Tiers:            append([]string(nil), m.Tiers...),
			})
		}
	}

	// 5. Bindings (sorted deterministically)
	bKeys := make([]string, 0, len(r.Plugins.Bindings))
	for k := range r.Plugins.Bindings {
		bKeys = append(bKeys, k)
	}
	sort.Strings(bKeys)
	for _, k := range bKeys {
		b := r.Plugins.Bindings[k]
		rep.Bindings = append(rep.Bindings, GuideBindingRow{
			Harness:       k,
			DefaultVendor: b.DefaultVendor,
			ModelVendors:  b.ModelVendors,
		})
	}

	sort.Slice(rep.Harnesses, func(i, j int) bool { return rep.Harnesses[i].ID < rep.Harnesses[j].ID })
	sort.Slice(rep.Vendors, func(i, j int) bool { return rep.Vendors[i].ID < rep.Vendors[j].ID })
	sort.Slice(rep.Models, func(i, j int) bool {
		if rep.Models[i].Vendor != rep.Models[j].Vendor {
			return rep.Models[i].Vendor < rep.Models[j].Vendor
		}
		return rep.Models[i].ID < rep.Models[j].ID
	})

	enforceGuideReportBudget(&rep)
	return rep
}

// EnforceGuideReportBudget enforces the hard 512 KiB newline-framed JSON cap
// across EVERY report section (models first, then optional row detail/adapter
// metadata, then bindings/vendors/harnesses), guaranteeing valid framed JSON
// <= MaxGuideReportBytes even in the zero-model worst case.
func EnforceGuideReportBudget(rep *RuntimeGuideReport) {
	enforceGuideReportBudget(rep)
}

func enforceGuideReportBudget(rep *RuntimeGuideReport) {
	if _, err := pluginsdk.EncodeBoundedJSONLine(rep, MaxGuideReportBytes); err == nil {
		return
	}
	rep.Truncated = true
	// Phase 1: binary-search trim models.
	lo, hi := 0, len(rep.Models)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		cand := *rep
		cand.Models = rep.Models[:mid]
		if _, err := pluginsdk.EncodeBoundedJSONLine(&cand, MaxGuideReportBytes); err == nil {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	rep.Models = rep.Models[:lo]
	if _, err := pluginsdk.EncodeBoundedJSONLine(rep, MaxGuideReportBytes); err == nil {
		return
	}
	// Phase 2: strip optional bulky metadata on harness and vendor rows.
	for i := range rep.Harnesses {
		rep.Harnesses[i].StructuredAdapter = nil
		rep.Harnesses[i].Detail = ""
		rep.Harnesses[i].DisplayName = ""
		rep.Harnesses[i].WireProtocols = nil
		rep.Harnesses[i].Binary = ""
		rep.Harnesses[i].Version = ""
	}
	for i := range rep.Vendors {
		rep.Vendors[i].Detail = ""
		rep.Vendors[i].DisplayName = ""
		rep.Vendors[i].WireProtocols = nil
		rep.Vendors[i].CompatibleHarnesses = nil
		rep.Vendors[i].MissingAuthEnv = nil
		rep.Vendors[i].Version = ""
	}
	if _, err := pluginsdk.EncodeBoundedJSONLine(rep, MaxGuideReportBytes); err == nil {
		return
	}
	// Phase 3: trim bindings, then vendors, then harnesses if still oversized.
	for len(rep.Bindings) > 0 {
		rep.Bindings = rep.Bindings[:len(rep.Bindings)-1]
		if _, err := pluginsdk.EncodeBoundedJSONLine(rep, MaxGuideReportBytes); err == nil {
			return
		}
	}
	for len(rep.Vendors) > 0 {
		rep.Vendors = rep.Vendors[:len(rep.Vendors)-1]
		if _, err := pluginsdk.EncodeBoundedJSONLine(rep, MaxGuideReportBytes); err == nil {
			return
		}
	}
	for len(rep.Harnesses) > 0 {
		rep.Harnesses = rep.Harnesses[:len(rep.Harnesses)-1]
		if _, err := pluginsdk.EncodeBoundedJSONLine(rep, MaxGuideReportBytes); err == nil {
			return
		}
	}
}

func errorCodeAndDetail(err error) (string, string) {
	if pe, ok := AsPluginError(err); ok {
		return pe.Code, pluginsdk.SanitizeDiagnostic(pe.Message, 256)
	}
	return pluginsdk.ErrPluginExecFailed, pluginsdk.SanitizeDiagnostic(err.Error(), 256)
}
