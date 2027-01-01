// Command curator-runtime exposes Curator Runtime's closed
// runtime-provider/v1 JSON CLI wire contract so external consumers (profile
// managers, supervised session hosts, seat tools) interact strictly across a
// versioned subprocess boundary without Go module coupling.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	claudedriver "github.com/relux-works/curator-runtime-go/pkg/agentic/systems/claude/sessiondriver"
	codexdriver "github.com/relux-works/curator-runtime-go/pkg/agentic/systems/codex/sessiondriver"
	"github.com/relux-works/curator-runtime-go/pkg/capabilitydrift"
	"github.com/relux-works/curator-runtime-go/pkg/extplugin"
	"github.com/relux-works/curator-runtime-go/pkg/harnessapi"
	"github.com/relux-works/curator-runtime-go/pkg/harnessregistry"
	"github.com/relux-works/curator-runtime-go/pkg/harnessvalue"
	"github.com/relux-works/curator-runtime-go/pkg/interactiverun"
	"github.com/relux-works/curator-runtime-go/pkg/launchspec"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"github.com/relux-works/curator-runtime-go/pkg/runtimecatalog"
	"github.com/relux-works/curator-runtime-go/pkg/runtimeusage"
	"github.com/relux-works/curator-runtime-go/pkg/sessiondriver"
	"github.com/relux-works/curator-runtime-go/pkg/vendorplugin"
)

const (
	protocolVersion = "runtime-provider/v1"
	providerName    = "curator-runtime"
	maxInputBytes   = 256 * 1024
)

type apiError struct {
	Code    string `json:"code"`
	Subject string `json:"subject,omitempty"`
	Message string `json:"message"`
}

type errorEnvelope struct {
	Protocol string   `json:"protocol"`
	Error    apiError `json:"error"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		_, _ = fmt.Fprintln(stdout, "curator-runtime (runtime-provider/v1): capabilities | drift | guide | home-plan | launch-compile | plugin-check | driver | usage | version")
		return 0
	}
	switch args[0] {
	case "version", "--version":
		return writeJSON(stdout, map[string]any{
			"protocol": protocolVersion,
			"provider": providerName,
		})
	case "capabilities":
		return cmdCapabilities(args[1:], stdout)
	case "drift":
		return cmdDrift(args[1:], stdout)
	case "guide":
		return cmdGuide(args[1:], stdin, stdout)
	case "home-plan":
		return cmdHomePlan(args[1:], stdin, stdout)
	case "launch-compile":
		return cmdLaunchCompile(args[1:], stdin, stdout)
	case "plugin-check":
		return cmdPluginCheck(args[1:], stdout)
	case "driver":
		return cmdDriver(args[1:], stdin, stdout)
	case "usage":
		return cmdUsage(args[1:], stdout, stderr)
	default:
		return writeError(stdout, "unknown_subcommand", fmt.Sprintf("unknown subcommand %q", args[0]), 2)
	}
}

func writeJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return 1
	}
	return 0
}

func writeError(w io.Writer, code, msg string, exitCode int) int {
	_ = writeJSON(w, errorEnvelope{
		Protocol: protocolVersion,
		Error:    apiError{Code: code, Message: msg},
	})
	return exitCode
}

func readInputJSON(inputFlag string, stdin io.Reader, dst any) error {
	var r io.Reader = stdin
	if inputFlag != "" && inputFlag != "-" {
		f, err := os.Open(inputFlag)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxInputBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxInputBytes {
		return errors.New("input_too_large")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty_input")
	}
	if !utf8.Valid(raw) {
		return errors.New("invalid_utf8")
	}
	if err := validateStrictRequestJSON(raw, dst); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing_json_tokens")
	}
	return nil
}

var (
	rawJSONType    = reflect.TypeOf(json.RawMessage(nil))
	compactionType = reflect.TypeOf(launchspec.CompactionSpec{})
)

func validateStrictRequestJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tree, err := parseUniqueReqToken(dec, 0)
	if err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing_json_tokens")
	}
	if _, ok := tree.(map[string]any); !ok {
		return errors.New("root_must_be_object")
	}
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return nil
	}
	return checkExactRequestType(tree, rv.Elem().Type(), true)
}

func checkExactRequestType(val any, t reflect.Type, nonNull bool) error {
	if val == nil {
		if nonNull {
			return errors.New("required field must not be null")
		}
		if t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map || t.Kind() == reflect.Interface {
			return nil
		}
		if t.Kind() == reflect.Struct {
			return fmt.Errorf("expected JSON object for %s, got null", t.Name())
		}
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == rawJSONType || t.Kind() == reflect.Interface {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("expected JSON object for %s", t.Name())
		}
		if t == compactionType {
			return nil
		}
		type fieldSpec struct {
			typ     reflect.Type
			nonNull bool
		}
		fields := make(map[string]fieldSpec, t.NumField())
		var collect func(reflect.Type)
		collect = func(st reflect.Type) {
			for i := 0; i < st.NumField(); i++ {
				f := st.Field(i)
				if !f.IsExported() {
					continue
				}
				tag := f.Tag.Get("json")
				if tag == "-" {
					continue
				}
				name, opts, _ := strings.Cut(tag, ",")
				if f.Anonymous && name == "" {
					ft := f.Type
					if ft.Kind() == reflect.Pointer {
						ft = ft.Elem()
					}
					if ft.Kind() == reflect.Struct {
						collect(ft)
						continue
					}
				}
				if name == "" {
					name = f.Name
				}
				omit := strings.Contains(opts, "omitempty") || strings.Contains(opts, "omitzero")
				k := f.Type.Kind()
				reqNonNull := !omit && k != reflect.Pointer && k != reflect.Slice && k != reflect.Map && k != reflect.Interface
				fields[name] = fieldSpec{typ: f.Type, nonNull: reqNonNull}
			}
		}
		collect(t)
		for k, child := range obj {
			fs, ok := fields[k]
			if !ok {
				return fmt.Errorf("unknown or mis-cased field %q", k)
			}
			if err := checkExactRequestType(child, fs.typ, fs.nonNull); err != nil {
				return fmt.Errorf("field %q: %w", k, err)
			}
		}
	case reflect.Slice:
		arr, ok := val.([]any)
		if !ok {
			return errors.New("expected JSON array")
		}
		for _, elem := range arr {
			if err := checkExactRequestType(elem, t.Elem(), false); err != nil {
				return err
			}
		}
	case reflect.Map:
		obj, ok := val.(map[string]any)
		if !ok {
			return errors.New("expected JSON map object")
		}
		for _, child := range obj {
			if err := checkExactRequestType(child, t.Elem(), false); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseUniqueReqToken(dec *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("json_depth_exceeded")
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
				return nil, errors.New("expected_string_key")
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("duplicate_json_key:%s", key)
			}
			val, err := parseUniqueReqToken(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return nil, errors.New("malformed_json_object")
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			elem, err := parseUniqueReqToken(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return nil, errors.New("malformed_json_array")
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected_json_delimiter")
	}
}

type probeDTO struct {
	Executable  string            `json:"executable"`
	Arguments   []string          `json:"arguments,omitempty"`
	TimeoutMS   int64             `json:"timeout_ms"`
	Environment map[string]string `json:"environment,omitempty"`
}

type harnessCapabilityDTO struct {
	ID            string                         `json:"id"`
	SystemID      string                         `json:"system_id,omitempty"`
	APIVersion    uint16                         `json:"api_version"`
	Capabilities  []string                       `json:"capabilities"`
	Probe         *probeDTO                      `json:"probe,omitempty"`
	VersionWindow *capabilitydrift.VersionWindow `json:"version_window,omitempty"`
}

func capabilityName(c harnessapi.Capability) string {
	switch c {
	case harnessapi.ManagedHome:
		return "managed_home"
	case harnessapi.InstructionOutput:
		return "instruction_output"
	case harnessapi.SkillProjection:
		return "skill_projection"
	case harnessapi.NativeSkillDiscovery:
		return "native_skill_discovery"
	case harnessapi.MCPInspection:
		return "mcp_inspection"
	case harnessapi.NativeMCPWrite:
		return "native_mcp_write"
	case harnessapi.ProjectContextOutput:
		return "project_context_output"
	case harnessapi.HomeLease:
		return "home_lease"
	case harnessapi.CredentialMetadata:
		return "credential_metadata"
	case harnessapi.TrustObservation:
		return "trust_observation"
	case harnessapi.ReleaseProbing:
		return "release_probing"
	default:
		return fmt.Sprintf("unknown_%d", uint16(c))
	}
}

type modelDTO struct {
	Vendor        vendorplugin.VendorID `json:"vendor"`
	ID            vendorplugin.ModelID  `json:"id"`
	AliasOf       vendorplugin.ModelID  `json:"alias_of"`
	Systems       []agentic.SystemID    `json:"systems"`
	EffortSupport string                `json:"effort_support"`
	Vocabulary    []string              `json:"vocabulary"`
	ContextWindow int                   `json:"context_window"`
}

type runtimeDTO struct {
	ID     vendorplugin.RuntimeID `json:"id"`
	System agentic.SystemID       `json:"system"`
	Vendor vendorplugin.VendorID  `json:"vendor"`
	Models []modelDTO             `json:"models"`
}

type modelCatalogDTO struct {
	SchemaVersion       int                     `json:"schema_version"`
	EffortOrder         []string                `json:"effort_order"`
	Vendors             []vendorplugin.VendorID `json:"vendors"`
	CompiledModels      []modelDTO              `json:"compiled_models"`
	RuntimeDeclarations []runtimeDTO            `json:"runtime_declarations"`
}

func catalogModels(vendor vendorplugin.VendorID, models []vendorplugin.Model) []modelDTO {
	rows := make([]modelDTO, 0, len(models))
	for _, model := range models {
		rows = append(rows, modelDTO{
			Vendor: vendor, ID: model.ID, AliasOf: model.AliasOf, Systems: model.Systems,
			EffortSupport: model.Effort.Support.String(), Vocabulary: append([]string{}, model.Effort.Vocabulary...),
			ContextWindow: model.ContextWindowTokens,
		})
	}
	slices.SortFunc(rows, func(a, b modelDTO) int { return strings.Compare(string(a.ID), string(b.ID)) })
	return rows
}

// The registry returns vendors and runtime declarations in ID order. Only
// vendor-unresolved runtimes carry their own models (for example, Muse).
func compiledModelCatalog(reg *vendorplugin.Registry) modelCatalogDTO {
	catalog := modelCatalogDTO{
		SchemaVersion: 1, EffortOrder: vendorplugin.EffortOrder(), Vendors: reg.VendorIDs(),
		CompiledModels: []modelDTO{}, RuntimeDeclarations: []runtimeDTO{},
	}
	for _, id := range catalog.Vendors {
		if vendor, ok := reg.Lookup(id); ok {
			catalog.CompiledModels = append(catalog.CompiledModels, catalogModels(id, vendor.Models())...)
		}
	}
	for _, decl := range reg.RuntimeDeclarations() {
		catalog.RuntimeDeclarations = append(catalog.RuntimeDeclarations, runtimeDTO{
			ID: decl.ID, System: decl.System, Vendor: decl.Vendor, Models: catalogModels(decl.Vendor, decl.Models),
		})
	}
	return catalog
}

func cmdCapabilities(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("capabilities", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	harnessFilter := fs.String("harness", "", "optional harness id or alias")
	curatorHomeFlag := fs.String("curator-home", "", "optional curator home to include registered external plugins")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return writeError(stdout, "invalid_flags", "usage: capabilities [--harness <id>] [--curator-home <dir>]", 2)
	}

	windows := map[string]capabilitydrift.VersionWindow{}
	for _, w := range capabilitydrift.SupportWindows() {
		windows[string(w.System)] = w
	}
	managedSpecs := harnessregistry.ManagedHomeSpecs()

	want := ""
	if strings.TrimSpace(*harnessFilter) != "" {
		want = string(harnessregistry.CanonicalID(harnessapi.ID(strings.TrimSpace(*harnessFilter))))
	}

	ids := harnessregistry.IDs()
	var harnesses []harnessCapabilityDTO
	found := false
	for _, id := range ids {
		if want != "" && string(id) != want {
			continue
		}
		adapter, err := harnessregistry.Lookup(id)
		if err != nil {
			continue
		}
		found = true
		capNames := []string{}
		for _, c := range adapter.Capabilities().Values() {
			capNames = append(capNames, capabilityName(c))
		}
		dto := harnessCapabilityDTO{
			ID:           string(id),
			APIVersion:   uint16(adapter.APIVersion()),
			Capabilities: capNames,
		}
		if sysID, err := harnessregistry.ResolveSystemID(id); err == nil {
			dto.SystemID = string(sysID)
			if w, ok := windows[string(sysID)]; ok {
				wc := w
				dto.VersionWindow = &wc
			}
		}
		if ps, err := harnessregistry.ProbePolicy(id); err == nil {
			dto.Probe = &probeDTO{
				Executable:  ps.ExecutableAlias(),
				Arguments:   ps.Arguments(),
				TimeoutMS:   ps.Timeout().Milliseconds(),
				Environment: ps.Environment(),
			}
		}
		harnesses = append(harnesses, dto)
	}

	filteredManaged := make([]harnessapi.ManagedHomeSpec, 0, len(managedSpecs))
	for _, ms := range managedSpecs {
		if want != "" && ms.ID != want && ms.Alias != strings.TrimSpace(*harnessFilter) {
			continue
		}
		found = true
		filteredManaged = append(filteredManaged, ms)
	}

	var extHarnesses []extplugin.GuideHarnessRow
	var extVendors []extplugin.GuideVendorRow
	includeExternal := strings.TrimSpace(*curatorHomeFlag) != ""
	lookupHome := strings.TrimSpace(*curatorHomeFlag)
	if !includeExternal && want != "" && !found {
		lookupHome = extplugin.DefaultCuratorHome(os.Environ())
		includeExternal = lookupHome != ""
	}
	if includeExternal {
		reg, err := extplugin.LoadEffectiveRegistry(lookupHome, extplugin.DefaultSystemConfigPath)
		if err != nil {
			if strings.TrimSpace(*curatorHomeFlag) != "" {
				if pe, ok := extplugin.AsPluginError(err); ok {
					return writeError(stdout, pe.Code, pe.Message, 1)
				}
				return writeError(stdout, "config_unavailable", err.Error(), 1)
			}
		} else {
			sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stopSig()
			budgetCtx, cancelBudget := context.WithTimeout(sigCtx, time.Duration(extplugin.DefaultAggregateProbeTimeoutMS)*time.Millisecond)
			defer cancelBudget()
			if want != "" && !found {
				rawWant := strings.TrimSpace(*harnessFilter)
				if entry, exists := reg.Plugins.Harnesses[rawWant]; exists {
					found = true
					extHarnesses = append(extHarnesses, probeSingleHarnessRow(budgetCtx, reg, rawWant, entry))
				}
			} else {
				rep := reg.BuildGuideReport(budgetCtx, true, nil, extplugin.DefaultAggregateProbeTimeoutMS)
				for _, h := range rep.Harnesses {
					if h.Origin == "plugin" && (want == "" || h.ID == want) {
						extHarnesses = append(extHarnesses, h)
					}
				}
				for _, v := range rep.Vendors {
					if v.Origin == "plugin" {
						extVendors = append(extVendors, v)
					}
				}
			}
		}
	}
	if want != "" && !found {
		return writeError(stdout, "unknown_harness", fmt.Sprintf("unknown harness %q", *harnessFilter), 1)
	}

	drivers := []sessiondriver.Descriptor{
		claudedriver.Descriptor(),
		codexdriver.Descriptor(),
	}
	out := map[string]any{
		"protocol":           protocolVersion,
		"provider":           providerName,
		"default_id":         string(harnessregistry.DefaultID),
		"harnesses":          harnesses,
		"managed_home_specs": filteredManaged,
		"version_windows":    capabilitydrift.SupportWindows(),
		"session_drivers":    drivers,
		"model_catalog":      compiledModelCatalog(vendorplugin.Default),
	}
	if includeExternal {
		out["external_harnesses"] = extHarnesses
		out["external_vendors"] = extVendors
	}
	return writeJSON(stdout, out)
}

func probeSingleHarnessRow(ctx context.Context, reg *extplugin.EffectiveRegistry, id string, entry extplugin.HarnessPluginEntry) extplugin.GuideHarnessRow {
	if !entry.IsEnabled() {
		return extplugin.GuideHarnessRow{ID: id, Origin: "plugin", Status: "disabled"}
	}
	if ctx.Err() != nil {
		return extplugin.GuideHarnessRow{ID: id, Origin: "plugin", Status: "error", ErrorCode: pluginsdk.ErrPluginTimeout, Detail: "aggregate probe timeout exceeded"}
	}
	manifest, merr := reg.CallHarnessManifest(ctx, id)
	if merr != nil {
		code, msg := pluginErrDetail(merr)
		return extplugin.GuideHarnessRow{ID: id, Origin: "plugin", Status: "error", ErrorCode: code, Detail: msg}
	}
	pr, perr := reg.CallHarnessProbe(ctx, id)
	if perr != nil {
		code, msg := pluginErrDetail(perr)
		return extplugin.GuideHarnessRow{
			ID: id, Origin: "plugin", Status: "error", DisplayName: manifest.DisplayName, Version: manifest.Version,
			WireProtocols: manifest.SupportedWireProtocols, StructuredAdapter: manifest.StructuredAdapter,
			ErrorCode: code, Detail: msg,
		}
	}
	return extplugin.GuideHarnessRow{
		ID: id, Origin: "plugin", Status: pr.Status, DisplayName: manifest.DisplayName, Version: manifest.Version,
		Binary: pr.Binary, WireProtocols: manifest.SupportedWireProtocols, StructuredAdapter: manifest.StructuredAdapter,
		Detail: pluginsdk.SanitizeDiagnostic(pr.Detail, 256),
	}
}

func probeSingleVendorRow(ctx context.Context, reg *extplugin.EffectiveRegistry, id string, entry extplugin.VendorPluginEntry) extplugin.GuideVendorRow {
	if !entry.IsEnabled() {
		return extplugin.GuideVendorRow{ID: id, Origin: "plugin", Status: "disabled"}
	}
	if ctx.Err() != nil {
		return extplugin.GuideVendorRow{ID: id, Origin: "plugin", Status: "error", ErrorCode: pluginsdk.ErrPluginTimeout, Detail: "aggregate probe timeout exceeded"}
	}
	manifest, merr := reg.CallVendorManifest(ctx, id)
	if merr != nil {
		code, msg := pluginErrDetail(merr)
		return extplugin.GuideVendorRow{ID: id, Origin: "plugin", Status: "error", ErrorCode: code, Detail: msg}
	}
	pr, perr := reg.CallVendorProbe(ctx, id, &manifest, nil)
	if perr != nil {
		code, msg := pluginErrDetail(perr)
		return extplugin.GuideVendorRow{
			ID: id, Origin: "plugin", Status: "error", DisplayName: manifest.DisplayName, Version: manifest.Version,
			WireProtocols: manifest.WireProtocols, CompatibleHarnesses: manifest.CompatibleHarnesses,
			ErrorCode: code, Detail: msg,
		}
	}
	return extplugin.GuideVendorRow{
		ID: id, Origin: "plugin", Status: pr.Status, DisplayName: manifest.DisplayName, Version: manifest.Version,
		WireProtocols: manifest.WireProtocols, CompatibleHarnesses: manifest.CompatibleHarnesses,
		MissingAuthEnv: pr.MissingAuthEnv, Detail: pluginsdk.SanitizeDiagnostic(pr.Detail, 256),
	}
}

func pluginErrDetail(err error) (string, string) {
	if pe, ok := extplugin.AsPluginError(err); ok {
		return pe.Code, pluginsdk.SanitizeDiagnostic(pe.Message, 256)
	}
	return pluginsdk.ErrPluginExecFailed, pluginsdk.SanitizeDiagnostic(err.Error(), 256)
}

func cmdDrift(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	harnessFilter := fs.String("harness", "", "optional harness id or alias")
	strict := fs.Bool("strict", false, "exit non-zero if any drift error is reported")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return writeError(stdout, "invalid_flags", "usage: drift [--harness <id>] [--strict]", 2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var rep capabilitydrift.Report
	if strings.TrimSpace(*harnessFilter) != "" {
		hr := capabilitydrift.ProbeHarness(ctx, strings.TrimSpace(*harnessFilter), os.Environ())
		rep = capabilitydrift.Report{
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
			Harnesses: []capabilitydrift.HarnessReport{hr},
		}
		for _, f := range hr.Findings {
			switch f.Severity {
			case capabilitydrift.SeverityError:
				rep.ErrorCount++
			case capabilitydrift.SeverityWarn:
				rep.WarnCount++
			}
		}
		rep.Healthy = rep.ErrorCount == 0
	} else {
		rep = capabilitydrift.ProbeAll(ctx, os.Environ())
	}
	code := writeJSON(stdout, map[string]any{
		"protocol": protocolVersion,
		"provider": providerName,
		"report":   rep,
	})
	if code != 0 {
		return code
	}
	if *strict && !rep.Healthy {
		return 1
	}
	return 0
}

type homePlanRequest struct {
	Harness     string `json:"harness"`
	Op          string `json:"op"`
	Scope       string `json:"scope,omitempty"`
	Form        string `json:"form,omitempty"`
	ProbeOutput *struct {
		Executable string `json:"executable"`
		ExitCode   int    `json:"exit_code"`
		Stdout     string `json:"stdout"`
		Stderr     string `json:"stderr"`
	} `json:"probe_output,omitempty"`
}

func cmdHomePlan(args []string, stdin io.Reader, stdout io.Writer) int {
	fs := flag.NewFlagSet("home-plan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inputPath := fs.String("input", "-", "JSON input file or - for stdin")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return writeError(stdout, "invalid_flags", "usage: home-plan [--input <file|->]", 2)
	}
	var req homePlanRequest
	if err := readInputJSON(*inputPath, stdin, &req); err != nil {
		return writeError(stdout, "invalid_request", err.Error(), 2)
	}
	canonical := harnessregistry.CanonicalID(harnessapi.ID(strings.TrimSpace(req.Harness)))
	op := strings.TrimSpace(req.Op)
	if op == "" {
		op = "managed_spec"
	}

	if op == "managed_spec" {
		for _, ms := range harnessregistry.ManagedHomeSpecs() {
			if ms.ID == string(canonical) || (ms.Alias != "" && ms.Alias == strings.TrimSpace(req.Harness)) {
				return writeJSON(stdout, map[string]any{
					"protocol": protocolVersion,
					"harness":  ms.ID,
					"op":       op,
					"result":   ms,
				})
			}
		}
		return writeError(stdout, "unknown_managed_spec", fmt.Sprintf("no managed-home spec for %q", req.Harness), 1)
	}

	adapter, err := harnessregistry.Lookup(canonical)
	if err != nil {
		return writeError(stdout, refusalCode(err, "unknown_harness"), err.Error(), 1)
	}
	hctx := harnessapi.Context{}
	scope := harnessapi.UserScope
	if req.Scope == string(harnessapi.ProjectScope) {
		scope = harnessapi.ProjectScope
	} else if req.Scope != "" && req.Scope != string(harnessapi.UserScope) {
		return writeError(stdout, "harness_scope_unsupported", "scope must be user or project", 1)
	}
	form := harnessapi.Monolithic
	if req.Form == string(harnessapi.Referenced) {
		form = harnessapi.Referenced
	} else if req.Form != "" && req.Form != string(harnessapi.Monolithic) {
		return writeError(stdout, "environment_form_unsupported", "form must be monolithic or referenced", 1)
	}

	switch op {
	case "release_probe":
		ps, err := adapter.ReleaseProbe(hctx)
		if err != nil {
			return writeError(stdout, refusalCode(err, "probe_failed"), err.Error(), 1)
		}
		return writeJSON(stdout, map[string]any{
			"protocol": protocolVersion,
			"harness":  string(canonical),
			"op":       op,
			"result": probeDTO{
				Executable:  ps.ExecutableAlias(),
				Arguments:   ps.Arguments(),
				TimeoutMS:   ps.Timeout().Milliseconds(),
				Environment: ps.Environment(),
			},
		})
	case "parse_release_probe":
		if req.ProbeOutput == nil {
			return writeError(stdout, "invalid_request", "probe_output is required for parse_release_probe", 2)
		}
		po, err := harnessapi.NewProbeOutput([]byte(req.ProbeOutput.Stdout), []byte(req.ProbeOutput.Stderr), req.ProbeOutput.ExitCode)
		if err != nil {
			return writeError(stdout, refusalCode(err, "invalid_probe_output"), err.Error(), 1)
		}
		vr, err := adapter.ParseReleaseProbe(hctx, po)
		if err != nil {
			return writeError(stdout, refusalCode(err, "parse_release_failed"), err.Error(), 1)
		}
		return writeJSON(stdout, map[string]any{
			"protocol": protocolVersion,
			"harness":  string(canonical),
			"op":       op,
			"result": map[string]any{
				"version": vr.Version(),
			},
		})
	case "skills":
		sd, err := adapter.Skills(hctx, scope)
		if err != nil {
			return writeError(stdout, refusalCode(err, "skills_unsupported"), err.Error(), 1)
		}
		return writeJSON(stdout, map[string]any{
			"protocol": protocolVersion,
			"harness":  string(canonical),
			"op":       op,
			"result": map[string]any{
				"paths":            relPathStrings(sd.Paths().Paths()),
				"ignores":          relPathStrings(sd.IgnorePaths().Paths()),
				"scope":            string(sd.Scope()),
				"native_discovery": sd.NativeDiscovery(),
				"mirror":           sd.Mirror(),
			},
		})
	case "mcp":
		mc, err := adapter.MCP(hctx, scope)
		if err != nil {
			return writeError(stdout, refusalCode(err, "mcp_unsupported"), err.Error(), 1)
		}
		return writeJSON(stdout, map[string]any{
			"protocol": protocolVersion,
			"harness":  string(canonical),
			"op":       op,
			"result": map[string]any{
				"paths":          relPathStrings(mc.Paths().Paths()),
				"format":         string(mc.Format()),
				"inspect":        mc.Inspect(),
				"write":          mc.Write(),
				"requires_trust": mc.RequiresTrust(),
			},
		})
	case "home":
		hl, err := adapter.Home(hctx)
		if err != nil {
			return writeError(stdout, refusalCode(err, "home_unsupported"), err.Error(), 1)
		}
		return writeJSON(stdout, map[string]any{
			"protocol": protocolVersion,
			"harness":  string(canonical),
			"op":       op,
			"result": map[string]any{
				"environment":   hl.EnvironmentVariable(),
				"paths":         relPathStrings(hl.Roots().Paths()),
				"parent_valued": hl.ParentValued(),
			},
		})
	case "instructions":
		is, err := adapter.Instructions(hctx, form)
		if err != nil {
			return writeError(stdout, refusalCode(err, "instructions_unsupported"), err.Error(), 1)
		}
		return writeJSON(stdout, map[string]any{
			"protocol": protocolVersion,
			"harness":  string(canonical),
			"op":       op,
			"result": map[string]any{
				"paths": relPathStrings(is.Paths().Paths()),
				"form":  string(is.Form()),
			},
		})
	default:
		return writeError(stdout, "unsupported_op", fmt.Sprintf("unsupported home-plan op %q", op), 2)
	}
}

func relPathStrings(paths []harnessvalue.RelativePath) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, p.String())
	}
	return out
}

type effectivePermissionsDTO struct {
	Mode   string `json:"mode"`
	Locked bool   `json:"locked"`
}

type launchCompileRequest struct {
	Spec                  *launchspec.LaunchSpec      `json:"spec,omitempty"`
	Runtime               *launchspec.RuntimeSnapshot `json:"runtime,omitempty"`
	EnvID                 string                      `json:"env_id,omitempty"`
	Home                  string                      `json:"home,omitempty"`
	WorkDir               string                      `json:"work_dir,omitempty"`
	FallbackCwd           string                      `json:"fallback_cwd,omitempty"`
	Model                 string                      `json:"model,omitempty"`
	Effort                string                      `json:"effort,omitempty"`
	PermissionMode        string                      `json:"permission_mode,omitempty"`
	Continue              bool                        `json:"continue,omitempty"`
	ResumeID              string                      `json:"resume_id,omitempty"`
	NativeArgs            []string                    `json:"native_args,omitempty"`
	Context               *agentic.CuratorContext     `json:"context,omitempty"`
	Env                   []string                    `json:"env,omitempty"`
	ToolRelease           string                      `json:"tool_release,omitempty"`
	BannerMode            string                      `json:"banner_mode,omitempty"`
	CuratorHome           string                      `json:"curator_home,omitempty"`
	ExpectedPluginsSHA256 string                      `json:"expected_plugins_sha256,omitempty"`
	EffectivePermissions  *effectivePermissionsDTO    `json:"effective_permissions,omitempty"`
	AuthEnvPresent        map[string]bool             `json:"auth_env_present,omitempty"`
}

func cmdLaunchCompile(args []string, stdin io.Reader, stdout io.Writer) int {
	fs := flag.NewFlagSet("launch-compile", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inputPath := fs.String("input", "-", "JSON input file or - for stdin")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return writeError(stdout, "invalid_flags", "usage: launch-compile [--input <file|->]", 2)
	}
	var req launchCompileRequest
	if err := readInputJSON(*inputPath, stdin, &req); err != nil {
		return writeError(stdout, "invalid_request", err.Error(), 2)
	}
	// Never fall back to os.Environ(): callers omitting or passing an empty
	// req.Env MUST NOT receive arbitrary parent host secrets in compiled env.
	// Use strictly a minimal non-secret allowlist (PATH/HOME/USER) for binary
	// lookup when req.Env is omitted or empty.
	explicitEmptyEnv := req.Env != nil && len(req.Env) == 0
	env := req.Env
	if len(env) == 0 {
		env = minimalLaunchLookupEnv()
	}
	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	ctx, cancel := context.WithTimeout(sigCtx, 20*time.Second)
	defer cancel()

	curatorHome := strings.TrimSpace(req.CuratorHome)
	if curatorHome == "" {
		curatorHome = extplugin.DefaultCuratorHome(env)
	}
	reg, err := extplugin.LoadEffectiveRegistry(curatorHome, extplugin.DefaultSystemConfigPath)
	if err != nil {
		if pe, ok := extplugin.AsPluginError(err); ok {
			return writeError(stdout, pe.Code, pe.Message, 1)
		}
		return writeError(stdout, "config_unavailable", err.Error(), 1)
	}
	if err := reg.VerifyExpectedDigest(req.ExpectedPluginsSHA256); err != nil {
		if pe, ok := extplugin.AsPluginError(err); ok {
			return writeError(stdout, pe.Code, pe.Message, 1)
		}
		return writeError(stdout, "config_preimage_changed", err.Error(), 1)
	}

	var permPolicy *agentic.PermissionsPolicy
	if req.EffectivePermissions != nil {
		permPolicy = &agentic.PermissionsPolicy{
			Mode:   agentic.PermissionMode(strings.TrimSpace(req.EffectivePermissions.Mode)),
			Locked: req.EffectivePermissions.Locked,
		}
	}
	if req.Spec != nil && req.Continue && strings.TrimSpace(req.ResumeID) != "" {
		return writeError(stdout, "invalid_request", "cannot combine continue and resume_id", 2)
	}

	res, err := reg.ResolveAndCompile(ctx, extplugin.CompileRequest{
		Spec:              req.Spec,
		Runtime:           req.Runtime,
		EnvID:             req.EnvID,
		Home:              req.Home,
		WorkDir:           req.WorkDir,
		FallbackCwd:       req.FallbackCwd,
		Model:             req.Model,
		Effort:            req.Effort,
		PermissionMode:    req.PermissionMode,
		Continue:          req.Continue,
		ResumeID:          req.ResumeID,
		NativeArgs:        req.NativeArgs,
		Context:           req.Context,
		Env:               env,
		ToolRelease:       req.ToolRelease,
		BannerMode:        req.BannerMode,
		PermissionsPolicy: permPolicy,
		AuthEnvPresent:    req.AuthEnvPresent,
	})
	if err != nil {
		if pe, ok := extplugin.AsPluginError(err); ok {
			return writeError(stdout, pe.Code, pe.Message, 1)
		}
		var refusal *runtimecatalog.Refusal
		if errors.As(err, &refusal) {
			code := "catalog_" + string(refusal.Kind)
			if refusal.Kind == runtimecatalog.RefusalConflicting && refusal.Subject == "legacy_haligward_catalog_present" {
				code = refusal.Subject
			}
			_ = writeJSON(stdout, errorEnvelope{Protocol: protocolVersion, Error: apiError{
				Code: code, Subject: refusal.Subject, Message: refusal.Error(),
			}})
			return 1
		}
		return writeError(stdout, launchErrorCode(err), err.Error(), 1)
	}
	outEnv := res.Env
	outOverlay := res.EnvOverlay
	if explicitEmptyEnv {
		outOverlay = stripUnrequestedLookupKeys(res.EnvOverlay, req.Context)
		outEnv = sortedOverlayEnv(outOverlay)
	}
	out := map[string]any{
		"protocol":        protocolVersion,
		"provider":        providerName,
		"system":          res.System,
		"binary":          res.Binary,
		"argv":            res.Argv,
		"env":             outEnv,
		"env_overlay":     outOverlay,
		"tool_release":    res.ToolRelease,
		"permission_mode": res.PermissionMode,
		"banner":          res.Banner,
	}
	if res.Home != "" {
		out["home"] = res.Home
	}
	if len(res.EnvUnset) > 0 {
		out["env_unset"] = res.EnvUnset
	}
	if len(res.CredentialBindings) > 0 {
		out["credential_bindings"] = res.CredentialBindings
	}
	if res.StructuredAdapter != nil {
		out["structured_adapter"] = res.StructuredAdapter
	}
	return writeJSON(stdout, out)
}

type guideRequest struct {
	Protocol              string          `json:"protocol"`
	Probe                 bool            `json:"probe"`
	CuratorHome           string          `json:"curator_home,omitempty"`
	ExpectedPluginsSHA256 string          `json:"expected_plugins_sha256,omitempty"`
	AuthEnvPresent        map[string]bool `json:"auth_env_present,omitempty"`
	AggregateTimeoutMS    int             `json:"aggregate_timeout_ms,omitempty"`
}

func cmdGuide(args []string, stdin io.Reader, stdout io.Writer) int {
	fs := flag.NewFlagSet("guide", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inputPath := fs.String("input", "", "JSON input file or - for stdin")
	curatorHomeFlag := fs.String("curator-home", "", "curator home directory")
	probeFlag := fs.Bool("probe", false, "run live plugin manifest and probe checks")
	timeoutMSFlag := fs.Int("timeout-ms", extplugin.DefaultAggregateProbeTimeoutMS, "aggregate probe timeout in milliseconds")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return writeError(stdout, "invalid_flags", "usage: guide [--input <file|->] [--curator-home <dir>] [--probe] [--timeout-ms <ms>]", 2)
	}
	req := guideRequest{
		Protocol:           protocolVersion,
		Probe:              *probeFlag,
		CuratorHome:        strings.TrimSpace(*curatorHomeFlag),
		AggregateTimeoutMS: *timeoutMSFlag,
	}
	if *inputPath != "" {
		if err := readInputJSON(*inputPath, stdin, &req); err != nil {
			return writeError(stdout, "invalid_request", err.Error(), 2)
		}
		if req.Protocol != "" && req.Protocol != protocolVersion {
			return writeError(stdout, "plugin_protocol_mismatch", fmt.Sprintf("unsupported protocol %q", req.Protocol), 1)
		}
	}
	curatorHome := strings.TrimSpace(req.CuratorHome)
	if curatorHome == "" {
		curatorHome = extplugin.DefaultCuratorHome(os.Environ())
	}
	reg, err := extplugin.LoadEffectiveRegistry(curatorHome, extplugin.DefaultSystemConfigPath)
	if err != nil {
		if pe, ok := extplugin.AsPluginError(err); ok {
			return writeError(stdout, pe.Code, pe.Message, 1)
		}
		return writeError(stdout, "config_unavailable", err.Error(), 1)
	}
	if err := reg.VerifyExpectedDigest(req.ExpectedPluginsSHA256); err != nil {
		if pe, ok := extplugin.AsPluginError(err); ok {
			return writeError(stdout, pe.Code, pe.Message, 1)
		}
		return writeError(stdout, "config_preimage_changed", err.Error(), 1)
	}
	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	rep := reg.BuildGuideReport(sigCtx, req.Probe, req.AuthEnvPresent, req.AggregateTimeoutMS)
	return writeJSON(stdout, rep)
}

func cmdPluginCheck(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("plugin-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	curatorHomeFlag := fs.String("curator-home", "", "curator home directory")
	kindFlag := fs.String("kind", "", "optional filter: vendor or harness")
	idFlag := fs.String("id", "", "optional plugin id filter")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return writeError(stdout, "invalid_flags", "usage: plugin-check [--curator-home <dir>] [--kind vendor|harness] [--id <id>]", 2)
	}
	if *kindFlag != "" && *kindFlag != "vendor" && *kindFlag != "harness" {
		return writeError(stdout, "invalid_flags", "kind must be vendor or harness", 2)
	}
	curatorHome := strings.TrimSpace(*curatorHomeFlag)
	if curatorHome == "" {
		curatorHome = extplugin.DefaultCuratorHome(os.Environ())
	}
	reg, err := extplugin.LoadEffectiveRegistry(curatorHome, extplugin.DefaultSystemConfigPath)
	if err != nil {
		if pe, ok := extplugin.AsPluginError(err); ok {
			return writeError(stdout, pe.Code, pe.Message, 1)
		}
		return writeError(stdout, "config_unavailable", err.Error(), 1)
	}
	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	budgetCtx, cancelBudget := context.WithTimeout(sigCtx, time.Duration(extplugin.DefaultAggregateProbeTimeoutMS)*time.Millisecond)
	defer cancelBudget()

	healthy := true
	matched := 0
	var checked []map[string]any
	if *kindFlag == "" || *kindFlag == "vendor" {
		vIDs := make([]string, 0, len(reg.Plugins.Vendors))
		for id := range reg.Plugins.Vendors {
			if *idFlag != "" && id != *idFlag {
				continue
			}
			vIDs = append(vIDs, id)
		}
		slices.Sort(vIDs)
		for _, id := range vIDs {
			matched++
			v := probeSingleVendorRow(budgetCtx, reg, id, reg.Plugins.Vendors[id])
			if v.Status != pluginsdk.ProbeReady && v.Status != "disabled" {
				healthy = false
			}
			checked = append(checked, map[string]any{
				"kind": "vendor", "id": v.ID, "status": v.Status, "error_code": v.ErrorCode, "detail": v.Detail,
			})
		}
	}
	if *kindFlag == "" || *kindFlag == "harness" {
		hIDs := make([]string, 0, len(reg.Plugins.Harnesses))
		for id := range reg.Plugins.Harnesses {
			if *idFlag != "" && id != *idFlag {
				continue
			}
			hIDs = append(hIDs, id)
		}
		slices.Sort(hIDs)
		for _, id := range hIDs {
			matched++
			h := probeSingleHarnessRow(budgetCtx, reg, id, reg.Plugins.Harnesses[id])
			if h.Status != pluginsdk.ProbeReady && h.Status != "disabled" {
				healthy = false
			}
			checked = append(checked, map[string]any{
				"kind": "harness", "id": h.ID, "status": h.Status, "error_code": h.ErrorCode, "detail": h.Detail,
			})
		}
	}
	if *idFlag != "" && matched == 0 {
		return writeError(stdout, "unknown_plugin", fmt.Sprintf("plugin %q not registered", *idFlag), 1)
	}
	code := writeJSON(stdout, map[string]any{
		"protocol": protocolVersion,
		"provider": providerName,
		"healthy":  healthy,
		"plugins":  checked,
	})
	if code != 0 {
		return code
	}
	if !healthy {
		return 1
	}
	return 0
}

var launchLookupAllowlist = []string{"PATH", "HOME", "USER"}

func minimalLaunchLookupEnv() []string {
	out := make([]string, 0, len(launchLookupAllowlist))
	for _, k := range launchLookupAllowlist {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func stripUnrequestedLookupKeys(overlay map[string]string, frag *agentic.CuratorContext) map[string]string {
	cleaned := make(map[string]string, len(overlay))
	for k, v := range overlay {
		if slices.Contains(launchLookupAllowlist, k) {
			if frag == nil || frag.Env == nil {
				continue
			}
			if _, declared := frag.Env[k]; !declared {
				continue
			}
		}
		cleaned[k] = v
	}
	return cleaned
}

func sortedOverlayEnv(overlay map[string]string) []string {
	if len(overlay) == 0 {
		return []string{}
	}
	keys := make([]string, 0, len(overlay))
	for k := range overlay {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+overlay[k])
	}
	return out
}

func refusalCode(err error, fallback string) string {
	var r harnessapi.Refusal
	if errors.As(err, &r) && r.Code() != "" {
		return r.Code()
	}
	return fallback
}

func launchErrorCode(err error) string {
	switch {
	case errors.Is(err, interactiverun.ErrPermissionLocked), errors.Is(err, agentic.ErrPermissionPolicyLocked):
		return "permission_locked"
	case errors.Is(err, agentic.ErrExternalProviderUnsupported):
		return pluginsdk.ErrIncompatibleHarness
	case errors.Is(err, agentic.ErrExternalProviderInvalid):
		return pluginsdk.ErrPluginInvalidResponse
	case errors.Is(err, agentic.ErrPermissionModeUnverifiedRelease):
		return "permission_mode_unverified_release"
	case errors.Is(err, agentic.ErrToolReleaseUndetected):
		return "tool_release_undetected"
	case errors.Is(err, agentic.ErrUnknownSystem):
		return "unknown_system"
	case errors.Is(err, agentic.ErrEffortNotTransportable):
		return "effort_not_transportable"
	case errors.Is(err, agentic.ErrEffortMissing):
		return "effort_missing"
	case errors.Is(err, vendorplugin.ErrEffortNotInVocabulary):
		return "effort_not_in_vocabulary"
	case errors.Is(err, launchspec.ErrInvalidSpec):
		return "invalid_launch_spec"
	case errors.Is(err, launchspec.ErrInvalidSeat):
		return "invalid_seat"
	default:
		return "launch_compile_failed"
	}
}

type usageCLIArgs struct {
	vendor      string
	harness     string
	timeout     time.Duration
	curatorHome string
	jsonOutput  bool
}

func isUsageFlagLikeValue(tok string) bool {
	return strings.HasPrefix(tok, "-")
}

// parseUsageArgs implements the single grammar-aware CLI parser required by
// SPEC-006 CR-USAGE-001 (handling -/--/=, --json=true|false last-wins before
// --, rejecting flag-as-value, missing values, explicit empty values even if
// later repeated, control chars, out-of-range timeouts, and positional args).
func parseUsageArgs(args []string) (usageCLIArgs, bool, error) {
	parsed := usageCLIArgs{
		timeout: runtimeusage.DefaultTimeout,
	}
	var firstErr error
	recordErr := func(msg string) {
		if firstErr == nil {
			firstErr = errors.New(msg)
		}
	}

	i := 0
	for i < len(args) {
		tok := args[i]
		if tok == "--" {
			if i+1 < len(args) {
				recordErr("positional arguments are not allowed")
			}
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			recordErr("positional arguments are not allowed")
			i++
			continue
		}
		raw := strings.TrimPrefix(tok, "--")
		if raw == tok {
			raw = strings.TrimPrefix(tok, "-")
		}
		name, eqVal, hasEq := strings.Cut(raw, "=")
		switch name {
		case "json":
			if !hasEq {
				parsed.jsonOutput = true
			} else {
				switch eqVal {
				case "true":
					parsed.jsonOutput = true
				case "false":
					parsed.jsonOutput = false
				default:
					recordErr("invalid --json boolean value")
				}
			}
			i++
		case "vendor", "harness", "timeout", "curator-home":
			var val string
			if hasEq {
				val = eqVal
				i++
			} else {
				if i+1 >= len(args) || isUsageFlagLikeValue(args[i+1]) {
					recordErr("missing flag value")
					i++
					continue
				}
				val = args[i+1]
				i += 2
			}
			if strings.TrimSpace(val) == "" || runtimeusage.HasUnsafeChars(val) {
				recordErr("empty or unsafe flag value")
				continue
			}
			switch name {
			case "vendor":
				parsed.vendor = strings.TrimSpace(val)
			case "harness":
				parsed.harness = strings.TrimSpace(val)
			case "curator-home":
				parsed.curatorHome = strings.TrimSpace(val)
			case "timeout":
				d, err := time.ParseDuration(strings.TrimSpace(val))
				if err != nil || d < runtimeusage.MinTimeout || d > runtimeusage.MaxTimeout {
					recordErr("timeout out of bounds (500ms..60s)")
					continue
				}
				parsed.timeout = d
			}
		default:
			recordErr("unknown flag")
			i++
		}
	}
	return parsed, parsed.jsonOutput, firstErr
}

func writeUsageError(jsonMode bool, stdout, stderr io.Writer, code string, exitCode int) int {
	msg := runtimeusage.StaticCLIErrorMessage(code)
	if jsonMode {
		if writeJSON(stdout, errorEnvelope{
			Protocol: protocolVersion,
			Error:    apiError{Code: code, Message: msg},
		}) != 0 {
			return 1
		}
		return exitCode
	}
	if _, err := fmt.Fprintf(stderr, "curator-runtime usage: %s: %s\n", code, msg); err != nil {
		return 1
	}
	return exitCode
}

func cmdUsage(args []string, stdout, stderr io.Writer) int {
	parsed, jsonMode, parseErr := parseUsageArgs(args)
	if parseErr != nil {
		return writeUsageError(jsonMode, stdout, stderr, "invalid_flags", 2)
	}
	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	rep, secretVariants, err := runtimeusage.Run(sigCtx, runtimeusage.Options{
		Vendor:      parsed.vendor,
		Harness:     parsed.harness,
		Timeout:     parsed.timeout,
		CuratorHome: parsed.curatorHome,
		Env:         os.Environ(),
	})
	if err != nil {
		var preErr *runtimeusage.PreProbeError
		if errors.As(err, &preErr) && preErr != nil {
			return writeUsageError(jsonMode, stdout, stderr, preErr.Code, preErr.ExitCode)
		}
		return writeUsageError(jsonMode, stdout, stderr, "config_unavailable", 1)
	}

	if jsonMode {
		raw, err := runtimeusage.EncodeUsageJSONLine(&rep)
		if err != nil {
			return writeUsageError(true, stdout, stderr, "config_unavailable", 1)
		}
		if _, err := stdout.Write(raw); err != nil {
			return 1
		}
		return 0
	}
	if err := runtimeusage.FormatTable(stdout, rep, secretVariants); err != nil {
		return 1
	}
	return 0
}
