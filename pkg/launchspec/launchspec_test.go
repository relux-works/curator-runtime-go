package launchspec_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/launchspec"
)

func writeStubs(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	stubs := map[string]string{
		"agy":    "#!/bin/sh\necho '1.5.21'\n",
		"claude": "#!/bin/sh\necho '2.1.333 (Claude Code)'\n",
		"codex":  "#!/bin/sh\necho 'codex-cli 0.174.0'\n",
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"HOME=" + t.TempDir(), "PATH=" + dir}
}

func TestLaunchSpecSaveLoadCompileAndBanner(t *testing.T) {
	env := writeStubs(t)
	dir := t.TempDir()
	specPath := filepath.Join(dir, launchspec.SpecFilename)
	rtPath := filepath.Join(dir, launchspec.RuntimeFilename)

	spec := launchspec.LaunchSpec{
		Seat:        "cto",
		Environment: "cto",
		Harness:     "agy",
		Model:       "gemini-4-neon-xhigh",
		Effort:      "xhigh",
		Permissions: "yolo",
		Cwd:         "/work/repo",
		Resume:      launchspec.ResumeLast,
		Tags:        []string{"leads", "leads"},
	}
	if err := launchspec.SaveSpec(specPath, spec); err != nil {
		t.Fatalf("SaveSpec: %v", err)
	}
	info, err := os.Stat(specPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("launch.json mode = %o, want 0600", info.Mode().Perm())
	}

	loaded, err := launchspec.LoadSpec(specPath)
	if err != nil {
		t.Fatalf("LoadSpec: %v", err)
	}
	if loaded.Version != launchspec.CurrentVersion || loaded.Harness != "antigravity" || loaded.EffectiveBackend() != launchspec.BackendNative {
		t.Fatalf("unexpected normalized spec: %+v", loaded)
	}
	if !slices.Equal(loaded.Tags, []string{"leads"}) || !loaded.HasTag("LEADS") {
		t.Fatalf("unexpected tags: %v", loaded.Tags)
	}

	exitZero := 0
	rt := launchspec.RuntimeSnapshot{
		Seat:               "cto",
		LastConversationID: "conv-999",
		ProfileRev:         "sha256:abc",
		StartedAt:          "2026-12-01T13:00:00Z",
		ExitStatus:         &exitZero,
	}
	if err := launchspec.SaveRuntime(rtPath, rt); err != nil {
		t.Fatalf("SaveRuntime: %v", err)
	}
	loadedRT, err := launchspec.LoadRuntime(rtPath)
	if err != nil {
		t.Fatalf("LoadRuntime: %v", err)
	}

	// Resume "last" with RuntimeSnapshot.LastConversationID compiles to --resume conv-999.
	res, err := launchspec.Compile(context.Background(), loaded, &loadedRT, launchspec.CompileOptions{
		Home: "/managed/cto/antigravity",
		Env:  env,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	wantArgv := []string{"--gemini_dir", "/managed/cto/antigravity", "--model", "gemini-4-neon-xhigh", "--effort", "xhigh", "--dangerously-skip-permissions", "--resume", "conv-999"}
	if !slices.Equal(res.Argv, wantArgv) {
		t.Fatalf("argv = %v, want %v", res.Argv, wantArgv)
	}

	// Without RuntimeSnapshot, Resume "last" falls back to --continue.
	resCont, err := launchspec.Compile(context.Background(), loaded, nil, launchspec.CompileOptions{
		Home: "/managed/cto/antigravity",
		Env:  env,
	})
	if err != nil {
		t.Fatalf("Compile(no runtime): %v", err)
	}
	if resCont.Argv[len(resCont.Argv)-1] != "--continue" {
		t.Fatalf("expected trailing --continue, got %v", resCont.Argv)
	}

	banner := launchspec.FormatBanner(loaded, &loadedRT, "saved")
	wantBanner := "seat=cto harness=antigravity model=gemini-4-neon-xhigh effort=xhigh perms=yolo backend=native cwd=/work/repo resume=conv-999 [saved]"
	if banner != wantBanner {
		t.Fatalf("banner = %q, want %q", banner, wantBanner)
	}
}

func TestLaunchSpecApplyOverridesAndRefusals(t *testing.T) {
	base := launchspec.LaunchSpec{
		Seat:        "worker-1",
		Environment: "default",
		Harness:     "codex",
		Model:       "gpt-6.1-sol",
		Effort:      "medium",
		Permissions: "native",
	}
	newModel := "gpt-6.2-sol"
	newEffort := "high"
	newBackend := "tmux"
	updated, changed := launchspec.ApplyOverrides(base, launchspec.Overrides{
		Model:   &newModel,
		Effort:  &newEffort,
		Backend: &newBackend,
	})
	if !changed || updated.Model != "gpt-6.2-sol" || updated.Effort != "high" || updated.EffectiveBackend() != launchspec.BackendTmux {
		t.Fatalf("ApplyOverrides mismatch: changed=%v updated=%+v", changed, updated)
	}
	if _, changedAgain := launchspec.ApplyOverrides(updated, launchspec.Overrides{Model: &newModel}); changedAgain {
		t.Fatalf("expected identical override to report changed=false")
	}

	// Unknown / raw shell command fields MUST be refused.
	rawShellJSON := []byte(`{"version":"launch-spec/v1","seat":"bad","harness":"codex","command":"rm -rf /"}`)
	if _, err := launchspec.DecodeSpec(rawShellJSON); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for raw command field, got %v", err)
	}

	// Path traversal in seat name MUST be refused.
	badSeatJSON := []byte(`{"version":"launch-spec/v1","seat":"../escape","harness":"codex"}`)
	if _, err := launchspec.DecodeSpec(badSeatJSON); !errors.Is(err, launchspec.ErrInvalidSeat) {
		t.Fatalf("expected ErrInvalidSeat for traversal seat, got %v", err)
	}

	// Unknown backend MUST be refused.
	badBackend := []byte(`{"version":"launch-spec/v1","seat":"ok","harness":"codex","backend":"screen"}`)
	if _, err := launchspec.DecodeSpec(badBackend); !errors.Is(err, launchspec.ErrInvalidSpec) || !strings.Contains(err.Error(), "backend") {
		t.Fatalf("expected invalid backend refusal, got %v", err)
	}
}

// A saved Codex spec compiles against the probed 0.174.0 stub to the exact
// model, effort, the one yolo bypass and `resume --last`; the same spec on a
// stub reporting 1.0.0 (past the major cutover) refuses with the unverified
// release error and no argv. Planning only; the stub never runs a session.
func TestLaunchSpecCompilesCodexResumeLastOn0174(t *testing.T) {
	spec := launchspec.LaunchSpec{
		Seat:        "worker-1",
		Environment: "default",
		Harness:     "codex",
		Model:       "gpt-6.2-sol",
		Effort:      "high",
		Permissions: "yolo",
		Resume:      launchspec.ResumeLast,
	}
	opts := launchspec.CompileOptions{Home: "/managed/worker-1/codex_cli", Env: writeStubs(t)}
	res, err := launchspec.Compile(context.Background(), spec, nil, opts)
	if err != nil {
		t.Fatalf("Compile(codex 0.174.0): %v", err)
	}
	want := []string{"-m", "gpt-6.2-sol", "-c", `model_reasoning_effort="high"`, "--dangerously-bypass-approvals-and-sandbox", "resume", "--last"}
	if !slices.Equal(res.Argv, want) {
		t.Fatalf("argv = %v, want %v", res.Argv, want)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "codex"), []byte("#!/bin/sh\necho 'codex-cli 1.0.0'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	opts.Env = []string{"HOME=" + t.TempDir(), "PATH=" + dir}
	refused, err := launchspec.Compile(context.Background(), spec, nil, opts)
	if !errors.Is(err, agentic.ErrPermissionModeUnverifiedRelease) {
		t.Fatalf("Compile(codex 1.0.0) err = %v, want ErrPermissionModeUnverifiedRelease", err)
	}
	if len(refused.Argv) != 0 {
		t.Fatalf("refused compile returned argv %v", refused.Argv)
	}
}

func TestLaunchSpecModeExtraArgsAndAttachments(t *testing.T) {
	// 1. Existing 13-field spec without optional fields round-trips without emitting mode/extra_args/attachments.
	legacy := []byte(`{"version":"launch-spec/v1","seat":"cto","environment":"cto","harness":"antigravity","backend":"native"}`)
	spec, err := launchspec.DecodeSpec(legacy)
	if err != nil {
		t.Fatalf("DecodeSpec(legacy): %v", err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, launchspec.SpecFilename)
	if err := launchspec.SaveSpec(path, spec); err != nil {
		t.Fatalf("SaveSpec(legacy): %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{`"attachments"`, `"mode"`, `"extra_args"`, `"interactive_delivery"`} {
		if strings.Contains(string(raw), absent) {
			t.Fatalf("legacy spec unexpectedly serialized %s:\n%s", absent, raw)
		}
	}
	for _, delivery := range []string{launchspec.InteractiveDeliveryAuto, launchspec.InteractiveDeliveryWaitOnly} {
		dec, err := launchspec.DecodeSpec([]byte(`{"version":"launch-spec/v1","seat":"lead","harness":"antigravity","backend":"native","interactive_delivery":"` + delivery + `"}`))
		if err != nil {
			t.Fatalf("DecodeSpec(interactive_delivery=%s): %v", delivery, err)
		}
		if dec.InteractiveDelivery != delivery {
			t.Fatalf("unexpected interactive_delivery: %q", dec.InteractiveDelivery)
		}
	}

	// 2. Valid mode, extra_args, and abstract attachment slots decode and round-trip.
	withAtt := []byte(`{
		"version": "launch-spec/v1",
		"seat": "lead",
		"environment": "lead",
		"harness": "antigravity",
		"backend": "native",
		"mode": "interactive",
		"extra_args": ["--flag", "value"],
		"attachments": [
			{ "slot": "comms" },
			{ "slot": "board", "required": true },
			{ "slot": "identity", "params": { "profile_id": "id/owner.lead" } }
		]
	}`)
	loaded, err := launchspec.DecodeSpec(withAtt)
	if err != nil {
		t.Fatalf("DecodeSpec(attachments): %v", err)
	}
	if loaded.Mode != launchspec.ModeInteractive || len(loaded.ExtraArgs) != 2 || len(loaded.Attachments) != 3 {
		t.Fatalf("unexpected decoded spec: %+v", loaded)
	}
	if loaded.Attachments[0].Required || !loaded.Attachments[1].Required || loaded.Attachments[2].Params["profile_id"] != "id/owner.lead" {
		t.Fatalf("unexpected attachments: %+v", loaded.Attachments)
	}
	// Saved extra_args MUST be compiled into argv before invocation NativeArgs.
	compiled, err := launchspec.Compile(context.Background(), loaded, nil, launchspec.CompileOptions{
		Home:       "/managed/lead/antigravity",
		Env:        writeStubs(t),
		NativeArgs: []string{"--tail"},
	})
	if err != nil {
		t.Fatalf("Compile(extra_args): %v", err)
	}
	if len(compiled.Argv) < 3 || !slices.Equal(compiled.Argv[len(compiled.Argv)-3:], []string{"--flag", "value", "--tail"}) {
		t.Fatalf("compiled argv missing extra_args + native_args: %v", compiled.Argv)
	}

	// 3. Negative vectors: invalid slot, duplicate slot, >16 attachments, unknown field,
	// invalid param key, >16 params, >512B value, control bytes, headless+backend.
	tooManySlots := make([]string, 0, 17)
	for i := 0; i < 17; i++ {
		tooManySlots = append(tooManySlots, `{"slot":"s`+string(rune('a'+i))+`"}`)
	}
	tooManyParams := make([]string, 0, 17)
	for i := 0; i < 17; i++ {
		tooManyParams = append(tooManyParams, `"p`+string(rune('a'+i))+`":"v"`)
	}
	badCases := []struct {
		name string
		json string
	}{
		{"unknown_attachment_field", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"comms","extra":1}]}`},
		{"uppercase_slot", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"Comms"}]}`},
		{"digit_start_slot", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"1comms"}]}`},
		{"oversized_slot", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"a12345678901234567890123456789012"}]}`},
		{"duplicate_slot", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"comms"},{"slot":"comms"}]}`},
		{"too_many_attachments", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[` + strings.Join(tooManySlots, ",") + `]}`},
		{"invalid_param_key", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"comms","params":{"BadKey":"v"}}]}`},
		{"too_many_params", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"comms","params":{` + strings.Join(tooManyParams, ",") + `}}]}`},
		{"oversized_param_val", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"comms","params":{"k":"` + strings.Repeat("a", 513) + `"}}]}`},
		{"control_param_val", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"comms","params":{"k":"bad\nval"}}]}`},
		{"del_param_val", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"slot":"comms","params":{"k":"bad` + "\x7f" + `val"}}]}`},
		{"headless_with_backend", `{"version":"launch-spec/v1","seat":"s","harness":"codex","mode":"headless","backend":"native"}`},
		{"invalid_mode", `{"version":"launch-spec/v1","seat":"s","harness":"codex","mode":"daemon"}`},
		{"padded_mode", `{"version":"launch-spec/v1","seat":"s","harness":"codex","mode":" interactive "}`},
		{"extra_args_control", `{"version":"launch-spec/v1","seat":"s","harness":"codex","extra_args":["ok","bad\narg"]}`},
		{"invalid_interactive_delivery", `{"version":"launch-spec/v1","seat":"s","harness":"codex","interactive_delivery":"invalid"}`},
		{"padded_interactive_delivery", `{"version":"launch-spec/v1","seat":"s","harness":"codex","interactive_delivery":" wait_only "}`},
		{"upper_interactive_delivery", `{"version":"launch-spec/v1","seat":"s","harness":"codex","interactive_delivery":"AUTO"}`},
	}
	for _, tc := range badCases {
		if _, err := launchspec.DecodeSpec([]byte(tc.json)); !errors.Is(err, launchspec.ErrInvalidSpec) {
			t.Errorf("case %s: expected ErrInvalidSpec, got %v", tc.name, err)
		}
	}
}

func TestResolveResumeContinueAlias(t *testing.T) {
	rt := &launchspec.RuntimeSnapshot{
		Seat:               "lead",
		LastConversationID: "conv-42",
	}
	for _, raw := range []string{launchspec.ResumeContinue, "CONTINUE", "  Continue  ", launchspec.ResumeLast} {
		cont, rid, label := launchspec.ResolveResume(launchspec.LaunchSpec{Resume: raw}, nil)
		if !cont || rid != "" || label != launchspec.ResumeLast {
			t.Fatalf("ResolveResume(%q, nil) = (%v, %q, %q), want (true, \"\", %q)", raw, cont, rid, label, launchspec.ResumeLast)
		}
		cont, rid, label = launchspec.ResolveResume(launchspec.LaunchSpec{Resume: raw}, rt)
		if cont || rid != "conv-42" || label != "conv-42" {
			t.Fatalf("ResolveResume(%q, rt) = (%v, %q, %q), want (false, \"conv-42\", \"conv-42\")", raw, cont, rid, label)
		}
	}
	// Non-alias IDs containing "continue" as a substring MUST stay literal session IDs.
	cont, rid, label := launchspec.ResolveResume(launchspec.LaunchSpec{Resume: "sess-continue-1"}, nil)
	if cont || rid != "sess-continue-1" || label != "sess-continue-1" {
		t.Fatalf("ResolveResume(sess-continue-1, nil) = (%v, %q, %q), want literal ID", cont, rid, label)
	}
	// New / empty MUST NOT continue.
	for _, raw := range []string{"", "new", "NEW"} {
		cont, rid, label := launchspec.ResolveResume(launchspec.LaunchSpec{Resume: raw}, rt)
		if cont || rid != "" || label != launchspec.ResumeNew {
			t.Fatalf("ResolveResume(%q, rt) = (%v, %q, %q), want (false, \"\", %q)", raw, cont, rid, label, launchspec.ResumeNew)
		}
	}

	// End-to-end Compile: resume="continue" MUST emit --continue / resume --last, NEVER --resume continue.
	env := writeStubs(t)
	agyRes, err := launchspec.Compile(context.Background(), launchspec.LaunchSpec{
		Seat: "lead", Harness: "antigravity", Resume: launchspec.ResumeContinue,
	}, nil, launchspec.CompileOptions{Home: "/managed/lead/antigravity", Env: env})
	if err != nil {
		t.Fatalf("Compile(antigravity continue): %v", err)
	}
	if !slices.Contains(agyRes.Argv, "--continue") || slices.Contains(agyRes.Argv, "--resume") {
		t.Fatalf("antigravity resume=continue compiled wrong argv: %v", agyRes.Argv)
	}
	codexRes, err := launchspec.Compile(context.Background(), launchspec.LaunchSpec{
		Seat: "lead", Harness: "codex", Resume: "CONTINUE",
	}, nil, launchspec.CompileOptions{Home: "/managed/lead/codex_cli", Env: env})
	if err != nil {
		t.Fatalf("Compile(codex CONTINUE): %v", err)
	}
	if len(codexRes.Argv) < 2 || !slices.Equal(codexRes.Argv[len(codexRes.Argv)-2:], []string{"resume", "--last"}) {
		t.Fatalf("codex resume=CONTINUE compiled wrong argv: %v", codexRes.Argv)
	}
}

func TestLaunchSpecCompactionMixedVersionAndRefusals(t *testing.T) {
	env := writeStubs(t)

	// 1. Old launch.json without compaction omits compaction on round-trip (both IsZero and marshaled JSON).
	oldRaw := []byte(`{"version":"launch-spec/v1","seat":"lead","environment":"lead","harness":"antigravity","backend":"native"}`)
	oldSpec, err := launchspec.DecodeSpec(oldRaw)
	if err != nil {
		t.Fatalf("DecodeSpec(old): %v", err)
	}
	if !oldSpec.Compaction.IsZero() {
		t.Fatalf("expected zero Compaction on legacy spec, got %+v", oldSpec.Compaction)
	}
	oldMarshaled, err := json.Marshal(oldSpec)
	if err != nil {
		t.Fatalf("json.Marshal(oldSpec): %v", err)
	}
	if strings.Contains(string(oldMarshaled), "compaction") {
		t.Fatalf("legacy LaunchSpec marshal unexpectedly emitted compaction: %s", oldMarshaled)
	}

	// 2. New launch.json with host-only compaction parses cleanly and compiles byte-identically to old spec.
	newRaw := []byte(`{"version":"launch-spec/v1","seat":"lead","environment":"lead","harness":"antigravity","backend":"native","compaction":{"policy":"manual","action":"native_slash","adapter_id":"antigravity.native-slash.v1","verified_release":"1.5.21"}}`)
	newSpec, err := launchspec.DecodeSpec(newRaw)
	if err != nil {
		t.Fatalf("DecodeSpec(new native_slash): %v", err)
	}
	if newSpec.Compaction.Policy != launchspec.CompactionPolicyManual || newSpec.Compaction.Action != "native_slash" || newSpec.Compaction.AdapterID != "antigravity.native-slash.v1" || newSpec.Compaction.VerifiedRelease != "1.5.21" {
		t.Fatalf("unexpected Compaction decoded: %+v", newSpec.Compaction)
	}
	resOld, err := launchspec.Compile(context.Background(), oldSpec, nil, launchspec.CompileOptions{Home: "/managed/lead/antigravity", Env: env})
	if err != nil {
		t.Fatalf("Compile(old): %v", err)
	}
	resNew, err := launchspec.Compile(context.Background(), newSpec, nil, launchspec.CompileOptions{Home: "/managed/lead/antigravity", Env: env})
	if err != nil {
		t.Fatalf("Compile(new): %v", err)
	}
	if !slices.Equal(resOld.Argv, resNew.Argv) || !slices.Equal(resOld.Env, resNew.Env) || resOld.Binary != resNew.Binary {
		t.Fatalf("host-only compaction altered Compile result:\nold=%+v\nnew=%+v", resOld, resNew)
	}
	if launchspec.FormatBanner(oldSpec, nil, "up") != launchspec.FormatBanner(newSpec, nil, "up") {
		t.Fatalf("host-only compaction altered FormatBanner")
	}

	// 3. Policy-only, headless session_rotate, vendor prerelease+build grammar, empty object, and whitespace-padded shared 256 KiB budget.
	wsPad := strings.Repeat(" ", 5000)
	maxID64 := "a" + strings.Repeat("b", 63)
	maxRel64 := "1" + strings.Repeat("0", 63)
	for _, validJSON := range []string{
		`{"version":"launch-spec/v1","seat":"h1","harness":"codex","mode":"headless","compaction":{"policy":"after_goal"}}`,
		`{"version":"launch-spec/v1","seat":"h2","harness":"codex","mode":"headless","compaction":{"policy":"after_goal","action":"session_rotate","adapter_id":"managed-headless.v1","verified_release":"v0.174.0-rc.1+build.2"}}`,
		`{"version":"launch-spec/v1","seat":"h3","harness":"codex","compaction":{"policy":"manual","action":"unsupported"}}`,
		`{"version":"launch-spec/v1","seat":"h4","harness":"codex","compaction":{}}`,
		`{"version":"launch-spec/v1","seat":"h5","harness":"codex","backend":"native","compaction":{` + wsPad + `"policy":"manual","action":"native_slash","adapter_id":"` + maxID64 + `","verified_release":"` + maxRel64 + `"` + wsPad + `}}`,
	} {
		if _, err := launchspec.DecodeSpec([]byte(validJSON)); err != nil {
			t.Errorf("valid compaction spec rejected (%d bytes): %v", len(validJSON), err)
		}
	}
	// Exact shared 256 KiB boundary: exact MaxSpecBytes accepted, MaxSpecBytes+1 rejected.
	baseExact := `{"version":"launch-spec/v1","seat":"h6","harness":"codex","compaction":{"policy":"manual"}}`
	exact256 := append([]byte(baseExact), bytes.Repeat([]byte(" "), launchspec.MaxSpecBytes-len(baseExact))...)
	if _, err := launchspec.DecodeSpec(exact256); err != nil {
		t.Fatalf("exact MaxSpecBytes (%d) LaunchSpec rejected: %v", len(exact256), err)
	}
	over256 := append(exact256, ' ')
	if _, err := launchspec.DecodeSpec(over256); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("MaxSpecBytes+1 (%d) LaunchSpec must fail with ErrInvalidSpec, got %v", len(over256), err)
	}

	// 4. ApplyOverrides changing backend away from native clears stale native_slash qualification while keeping policy.
	tmuxBackend := launchspec.BackendTmux
	updated, changed := launchspec.ApplyOverrides(newSpec, launchspec.Overrides{Backend: &tmuxBackend})
	if !changed || updated.Compaction.Policy != launchspec.CompactionPolicyManual || updated.Compaction.Action != "" || updated.Compaction.AdapterID != "" {
		t.Fatalf("ApplyOverrides failed to clear stale native_slash qualification: changed=%v compaction=%+v", changed, updated.Compaction)
	}
	if err := updated.Validate(); err != nil {
		t.Fatalf("updated spec after clearing stale qualification must validate: %v", err)
	}

	// 5. Negative fail-closed cases.
	badCases := []struct {
		name string
		raw  string
	}{
		{"null_compaction", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":null}`},
		{"enclosing_positional_array", `["launch-spec/v1","lead",null,"antigravity",null,null,null,null,null,null,null,null,null,null,null,null,null,null,{"policy":"manual"}]`},
		{"array_compaction_empty", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":[]}`},
		{"array_compaction_positional", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":["manual",null,null,null]}`},
		{"object_enum_policy", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"policy":{"manual":null}}}`},
		{"object_enum_action", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":{"native_slash":null}}}`},
		{"duplicate_enclosing_compaction", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"policy":"manual"},"compaction":{"policy":"after_goal"}}`},
		{"duplicate_enclosing_seat", `{"version":"launch-spec/v1","seat":"s","seat":"s2","harness":"codex"}`},
		{"miscased_enclosing_compaction", `{"version":"launch-spec/v1","seat":"s","harness":"codex","Compaction":{"policy":"manual"}}`},
		{"miscased_enclosing_seat", `{"version":"launch-spec/v1","Seat":"s","harness":"codex"}`},
		{"miscased_attachment_slot", `{"version":"launch-spec/v1","seat":"s","harness":"codex","attachments":[{"Slot":"vcs"}]}`},
		{"string_compaction", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":"after_goal"}`},
		{"unknown_command_key", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"command":"/compact"}}`},
		{"deferred_after_turns", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"policy":"after_turns"}}`},
		{"null_policy", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"policy":null}}`},
		{"empty_policy", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"policy":""}}`},
		{"upper_policy", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"policy":"AFTER_GOAL"}}`},
		{"duplicate_key", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"policy":"manual","policy":"after_goal"}}`},
		{"case_duplicate_key", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"policy":"manual","Policy":"after_goal"}}`},
		{"invalid_action", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"acp_method"}}`},
		{"dangling_adapter_on_unsupported", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"unsupported","adapter_id":"a.v1"}}`},
		{"dangling_release_on_policy_only", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"policy":"after_goal","verified_release":"1.0.0"}}`},
		{"native_slash_missing_adapter", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"native_slash","verified_release":"0.174.0"}}`},
		{"native_slash_missing_release", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"native_slash","adapter_id":"a.v1"}}`},
		{"native_slash_raw_slash_adapter", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"native_slash","adapter_id":"/compact","verified_release":"0.174.0"}}`},
		{"native_slash_raw_slash_release", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"/compact"}}`},
		{"native_slash_dash_release", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"-1.0.0"}}`},
		{"native_slash_dotdot_release", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"1.0..2"}}`},
		{"native_slash_65b_adapter", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"native_slash","adapter_id":"` + maxID64 + `x","verified_release":"0.174.0"}}`},
		{"native_slash_65b_release", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"` + maxRel64 + `0"}}`},
		{"native_slash_schematic_release", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"schematic"}}`},
		{"native_slash_on_tmux", `{"version":"launch-spec/v1","seat":"s","harness":"codex","backend":"tmux","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"0.174.0"}}`},
		{"native_slash_on_wait_only", `{"version":"launch-spec/v1","seat":"s","harness":"codex","backend":"native","interactive_delivery":"wait_only","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"0.174.0"}}`},
		{"native_slash_on_headless", `{"version":"launch-spec/v1","seat":"s","harness":"codex","mode":"headless","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"0.174.0"}}`},
		{"session_rotate_on_interactive", `{"version":"launch-spec/v1","seat":"s","harness":"codex","mode":"interactive","backend":"native","compaction":{"action":"session_rotate","adapter_id":"m.v1","verified_release":"0.174.0"}}`},
		{"session_rotate_missing_mode", `{"version":"launch-spec/v1","seat":"s","harness":"codex","compaction":{"action":"session_rotate","adapter_id":"m.v1","verified_release":"0.174.0"}}`},
		{"session_rotate_with_wait_only", `{"version":"launch-spec/v1","seat":"s","harness":"codex","mode":"headless","interactive_delivery":"wait_only","compaction":{"action":"session_rotate","adapter_id":"m.v1","verified_release":"0.174.0"}}`},
		{"session_rotate_with_auto", `{"version":"launch-spec/v1","seat":"s","harness":"codex","mode":"headless","interactive_delivery":"auto","compaction":{"action":"session_rotate","adapter_id":"m.v1","verified_release":"0.174.0"}}`},
		{"session_rotate_with_empty_delivery", `{"version":"launch-spec/v1","seat":"s","harness":"codex","mode":"headless","interactive_delivery":"","compaction":{"action":"session_rotate","adapter_id":"m.v1","verified_release":"0.174.0"}}`},
		{"explicit_empty_delivery", `{"version":"launch-spec/v1","seat":"s","harness":"codex","interactive_delivery":""}`},
	}
	for _, tc := range badCases {
		if _, err := launchspec.DecodeSpec([]byte(tc.raw)); !errors.Is(err, launchspec.ErrInvalidSpec) {
			t.Errorf("case %s: expected ErrInvalidSpec, got %v", tc.name, err)
		}
	}

	// 6. SaveSpec persistence boundary round-trip: checks final indented+newline size BEFORE atomic replacement and preserves prior file on overflow.
	persistPath := filepath.Join(t.TempDir(), "launch.json")
	if err := launchspec.SaveSpec(persistPath, oldSpec); err != nil {
		t.Fatalf("SaveSpec(initial): %v", err)
	}
	prevBytes, err := os.ReadFile(persistPath)
	if err != nil {
		t.Fatalf("ReadFile(initial): %v", err)
	}
	// Compact JSON <= MaxSpecBytes (262,144) that grows > MaxSpecBytes once MarshalIndent + '\n' runs MUST fail without clobbering persistPath.
	compactOver := oldSpec
	compactOver.ExtraArgs = []string{strings.Repeat("x", launchspec.MaxSpecBytes-140)}
	if compactRaw, err := json.Marshal(compactOver); err != nil || len(compactRaw) > launchspec.MaxSpecBytes {
		t.Fatalf("expected compact JSON <= MaxSpecBytes, got len=%d err=%v", len(compactRaw), err)
	}
	if err := launchspec.SaveSpec(persistPath, compactOver); !errors.Is(err, launchspec.ErrInvalidSpec) {
		t.Fatalf("SaveSpec(indented overflow) expected ErrInvalidSpec, got %v", err)
	}
	afterFail, err := os.ReadFile(persistPath)
	if err != nil || !bytes.Equal(afterFail, prevBytes) {
		t.Fatalf("SaveSpec overflow clobbered prior launch.json (err=%v)", err)
	}
	// Valid near-boundary spec whose indented+newline output <= MaxSpecBytes saves and reloads cleanly.
	nearOK := oldSpec
	nearOK.ExtraArgs = []string{strings.Repeat("y", launchspec.MaxSpecBytes-512)}
	if err := launchspec.SaveSpec(persistPath, nearOK); err != nil {
		t.Fatalf("SaveSpec(near boundary): %v", err)
	}
	reloaded, err := launchspec.LoadSpec(persistPath)
	if err != nil || !slices.Equal(reloaded.ExtraArgs, nearOK.ExtraArgs) {
		t.Fatalf("LoadSpec(near boundary) mismatch: err=%v", err)
	}
}
