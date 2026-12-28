package runtimeusage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/relux-works/curator-runtime-go/internal/releasegrammar"
	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/agy"
	"github.com/relux-works/curator-runtime-go/pkg/capabilitydrift"
	"github.com/relux-works/curator-runtime-go/pkg/providerquota"
	"golang.org/x/sys/unix"
)

const (
	maxQuotaJSONDepth       = 32
	maxQuotaJSONTokens      = 65536
	maxQuotaJSONStringBytes = 4096
	maxQuotaJSONArrayItems  = 256
)

type execHooks struct {
	beforeStart                  func()
	beforeExecReverify           func(physicalBinary string)
	afterAgyVersion              func(physicalBinary string)
	afterAgyPreflight            func(physicalBinary string)
	beforeAfterInitWrite         func()
	onBeforeAfterInitKernelWrite func()
	onWaitChReceived             func()
	delayLineEvtEmit             <-chan struct{}
	holdTeardownDrain            <-chan struct{}
	beforeScratchCleanup         func(dir string)
	beforeWorkerReturn           func()
	teardownGraceOverride        time.Duration
}

type fileIdentity struct {
	dev uint64
	ino uint64
}

type authorizedQuotaExec struct {
	plan           providerquota.QuotaPlan
	physicalBinary string
	expectedID     fileIdentity
	roots          *ProtectedRoots
	childEnv       []string
}

type execOutcome struct {
	stdout     []byte
	completed  bool
	id1Aborted bool
	waitErr    error
	refusal    string
}

func resolveCheckedExecutable(candidate string, roots *ProtectedRoots) (string, fileIdentity, error) {
	if !filepath.IsAbs(candidate) {
		return "", fileIdentity{}, providerquota.Refuse("binary_evidence_invalid")
	}
	phys, err := resolvePathPhysicalNoOpen(candidate)
	if err != nil {
		return "", fileIdentity{}, providerquota.Refuse("protected_root")
	}
	if roots != nil {
		for _, root := range roots.AllForBinary() {
			if pathWithin(root, candidate) || pathWithin(root, phys) {
				return "", fileIdentity{}, providerquota.Refuse("protected_root")
			}
		}
	}
	id, err := statRegularExecutable(phys)
	if err != nil {
		return "", fileIdentity{}, err
	}
	return phys, id, nil
}

func statRegularExecutable(physPath string) (fileIdentity, error) {
	var st unix.Stat_t
	if err := unix.Lstat(physPath, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fileIdentity{}, providerquota.Refuse("binary_not_found")
		}
		return fileIdentity{}, providerquota.Refuse("binary_evidence_invalid")
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return fileIdentity{}, providerquota.Refuse("binary_evidence_invalid")
	}
	if (st.Mode & 0o111) == 0 {
		return fileIdentity{}, providerquota.Refuse("binary_evidence_invalid")
	}
	return fileIdentity{dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}

func effectiveTeardownGrace(teardownDeadline time.Time, override time.Duration) time.Duration {
	if override > 0 {
		return override
	}
	grace := teardownGrace
	if !teardownDeadline.IsZero() {
		rem := time.Until(teardownDeadline)
		if rem < 0 {
			rem = 0
		}
		if rem < grace {
			grace = rem
		}
	}
	return grace
}

func makeVerifiedScratchDir(scratchParent string, roots *ProtectedRoots) (string, error) {
	rawParent := strings.TrimSpace(scratchParent)
	if rawParent == "" {
		rawParent = trimTrailingSep(os.TempDir())
	}
	rawAbs, err := toRawAbsPath(rawParent)
	if err != nil {
		return "", providerquota.Refuse("protected_root")
	}
	physParent, err := resolvePathPhysicalNoOpen(rawAbs)
	if err != nil {
		return "", providerquota.Refuse("protected_root")
	}
	if roots != nil {
		collides, cerr := roots.CollidesWithHarnessRoot(rawAbs)
		if cerr != nil || collides {
			return "", providerquota.Refuse("protected_root")
		}
		collides, cerr = roots.CollidesWithHarnessRoot(physParent)
		if cerr != nil || collides {
			return "", providerquota.Refuse("protected_root")
		}
	}
	dir, err := os.MkdirTemp(physParent, "curator-usage-*")
	if err != nil {
		return "", providerquota.Refuse("exec_failed")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", providerquota.Refuse("exec_failed")
	}
	if roots != nil {
		collides, cerr := roots.CollidesWithHarnessRoot(dir)
		if cerr != nil || collides {
			_ = os.RemoveAll(dir)
			return "", providerquota.Refuse("protected_root")
		}
	}
	return dir, nil
}

// removeScratchDirBounded removes a temporary scratch directory synchronously
// under normal conditions while bounding cleanup wait against the shared
// teardown deadline so slow filesystem teardown cannot overrun the command
// finalization budget.
func removeScratchDirBounded(dir string, deadline time.Time, hook func(string)) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if hook != nil {
			hook(dir)
		}
		_ = os.RemoveAll(dir)
	}()
	if deadline.IsZero() {
		<-done
		return
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		return
	}
	t := time.NewTimer(rem)
	defer func() {
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
	}()
	select {
	case <-done:
	case <-t.C:
	}
}

// preflightAgy resolves the agy binary through ProtectedRoots, captures its
// continuous (dev, ino) identity BEFORE the first preflight, executes isolated
// scratch-cwd --version and --help checks enforcing [VerifiedRelease, MaxReleaseExclusive)
// and exact RequiredQuotaFlags(), and returns a preflighted *agy.System (SPEC-006 CR-USAGE-004 #3).
func preflightAgy(
	ctx context.Context,
	sys *agy.System,
	binEnv []string,
	childEnv []string,
	roots *ProtectedRoots,
	scratchParent string,
	teardownDeadline time.Time,
	hooks execHooks,
) (*agy.System, *fileIdentity, error) {
	placeholder, err := sys.ResolveBinary(agentic.LaunchRequest{})
	if err != nil {
		return nil, nil, providerquota.Refuse("binary_not_found")
	}
	resolved, err := providerquota.ResolveBinary(
		providerquota.Request{Env: binEnv, ForbiddenRoots: roots.AllForBinary()},
		providerquota.BinarySpec{Name: placeholder},
		providerquota.NativeBinaryFS{},
	)
	if err != nil {
		return nil, nil, err
	}
	phys, id0, err := resolveCheckedExecutable(resolved, roots)
	if err != nil {
		return nil, nil, err
	}

	scratchDir, err := makeVerifiedScratchDir(scratchParent, roots)
	if err != nil {
		return nil, nil, err
	}
	defer removeScratchDirBounded(scratchDir, teardownDeadline, hooks.beforeScratchCleanup)

	// Pin AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true strictly on --version and --help
	// preflights (zero Keychain reads during preflight), while --print=/usage
	// preserves caller's AGY_CLI_FORCE_FILE_TOKEN_STORAGE via childEnv (SPEC-006 CR-USAGE-004 #3).
	preflightEnv := append([]string(nil), childEnv...)
	if spec := agy.ManagedHomeSpec(); spec.ForcedCredentialEnvVar != "" {
		preflightEnv = agentic.SetEnvValue(preflightEnv, spec.ForcedCredentialEnvVar, spec.ForcedCredentialEnvValue)
	}

	verOut, refusal := runIsolatedPreflight(ctx, phys, id0, roots, "--version", scratchDir, preflightEnv, MaxPreflightVersionBytes, MaxPreflightStderrBytes, false, teardownDeadline, hooks)
	if refusal != "" {
		if refusal == "exec_failed" {
			return nil, nil, providerquota.Refuse("tool_release_undetected")
		}
		return nil, nil, providerquota.Refuse(refusal)
	}
	line, _, _ := strings.Cut(string(verOut), "\n")
	fields := strings.Fields(line)
	if len(fields) == 0 || !releasegrammar.IsReleaseTriple(fields[0]) {
		return nil, nil, providerquota.Refuse("tool_release_undetected")
	}
	version := fields[0]

	minVerified := agy.ManagedHomeSpec().VerifiedRelease
	if cmp, ok := releasegrammar.CompareReleaseTriple(version, minVerified); !ok || cmp < 0 {
		return nil, nil, providerquota.Refuse("version_unsupported")
	}
	win, ok := capabilitydrift.WindowFor(string(sys.ID()))
	if !ok {
		return nil, nil, providerquota.Refuse("version_unsupported")
	}
	if cmp, ok := releasegrammar.CompareReleaseTriple(version, win.MaxReleaseExclusive); !ok || cmp >= 0 {
		return nil, nil, providerquota.Refuse("version_unsupported")
	}

	if hooks.afterAgyVersion != nil {
		hooks.afterAgyVersion(phys)
	}
	// Go flag-based CLIs (such as agy 1.6.4) print --help to stderr via flag.Usage();
	// capture bounded stderr strictly for in-memory RequiredQuotaFlags() matching
	// (never echoed or emitted to callers).
	helpOut, refusal := runIsolatedPreflight(ctx, phys, id0, roots, "--help", scratchDir, preflightEnv, MaxPreflightHelpBytes, MaxPreflightStderrBytes, true, teardownDeadline, hooks)
	if refusal != "" {
		if refusal == "exec_failed" {
			return nil, nil, providerquota.Refuse("capability_unsupported")
		}
		return nil, nil, providerquota.Refuse(refusal)
	}
	helpText := string(helpOut)
	for _, reqFlag := range agy.RequiredQuotaFlags() {
		if !hasRequiredHelpOption(helpText, reqFlag) {
			return nil, nil, providerquota.Refuse("capability_unsupported")
		}
	}

	if hooks.afterAgyPreflight != nil {
		hooks.afterAgyPreflight(phys)
	}
	return agy.NewWithRuntime(agy.Runtime{Executable: phys, Version: version}), &id0, nil
}

// hasRequiredHelpOption checks a required option from agy.RequiredQuotaFlags()
// against --help text. When reqFlag ends with "=" (e.g. "--print="), accepts an
// exact option-boundary match for either reqFlag or the bare flag name without
// trailing "=" (Go flag style such as "--print" emitted by agy 1.6.4 --help)
// while strictly rejecting prefix collisions like "--print-timeout".
func hasRequiredHelpOption(helpText, reqFlag string) bool {
	if hasExactHelpOption(helpText, reqFlag) {
		return true
	}
	if strings.HasSuffix(reqFlag, "=") {
		bare := strings.TrimSuffix(reqFlag, "=")
		if bare != "" && hasExactHelpOption(helpText, bare) {
			return true
		}
	}
	return false
}

// hasExactHelpOption checks that opt appears at exact CLI option boundaries in
// --help prose rather than as an accidental substring of another token.
func hasExactHelpOption(helpText, opt string) bool {
	if opt == "" {
		return false
	}
	search := helpText
	for {
		idx := strings.Index(search, opt)
		if idx < 0 {
			return false
		}
		leftOK := idx == 0 || isHelpLeftBoundary(search[idx-1])
		end := idx + len(opt)
		rightOK := false
		if strings.HasSuffix(opt, "=") {
			rightOK = end == len(search) || isHelpEqualsRightBoundary(search[end])
		} else {
			rightOK = end == len(search) || isHelpRightBoundary(search[end])
		}
		if leftOK && rightOK {
			return true
		}
		search = search[idx+1:]
	}
}

func isHelpLeftBoundary(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ',', '(', '[', '|', '\'', '"', '`':
		return true
	default:
		return false
	}
}

func isHelpRightBoundary(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '=', ',', ')', ']', '|', '\'', '"', '`', ':':
		return true
	default:
		return false
	}
}

func isHelpEqualsRightBoundary(b byte) bool {
	if isHelpRightBoundary(b) || b == '<' || b == '[' || b == '{' {
		return true
	}
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func runIsolatedPreflight(
	ctx context.Context,
	physBinary string,
	expectedID fileIdentity,
	roots *ProtectedRoots,
	arg string,
	scratchDir string,
	childEnv []string,
	stdoutCap int,
	stderrCap int,
	captureStderr bool,
	teardownDeadline time.Time,
	hooks execHooks,
) ([]byte, string) {
	if err := ctx.Err(); err != nil {
		return nil, "probe_timeout"
	}
	curID, err := statRegularExecutable(physBinary)
	if err != nil {
		return nil, providerquota.Reason(err)
	}
	if curID != expectedID {
		return nil, "binary_evidence_invalid"
	}
	if roots != nil {
		for _, root := range roots.AllForBinary() {
			if pathWithin(root, physBinary) {
				return nil, "protected_root"
			}
		}
	}

	cmd := exec.Command(physBinary, arg)
	cmd.Dir = scratchDir
	cmd.Env = nonNilSlice(childEnv)
	cmd.Stdin = nil
	cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}

	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, "exec_failed"
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		return nil, "exec_failed"
	}
	closeAll := func() {
		_ = outR.Close()
		_ = outW.Close()
		_ = errR.Close()
		_ = errW.Close()
	}
	cmd.Stdout = outW
	cmd.Stderr = errW

	if hooks.beforeStart != nil {
		hooks.beforeStart()
	}
	if err := ctx.Err(); err != nil {
		closeAll()
		return nil, "probe_timeout"
	}
	if err := cmd.Start(); err != nil {
		closeAll()
		return nil, "exec_failed"
	}
	_ = outW.Close()
	_ = errW.Close()
	defer func() {
		_ = outR.Close()
		_ = errR.Close()
	}()

	pgid := cmd.Process.Pid
	killGroup := func() {
		if pgid > 0 {
			_ = unix.Kill(-pgid, unix.SIGKILL)
		}
	}

	type drainOut struct {
		data     []byte
		overflow bool
	}
	outCh := make(chan drainOut, 1)
	errCh := make(chan drainOut, 1)
	waitCh := make(chan error, 1)

	go func(ch chan<- drainOut) {
		raw, _ := io.ReadAll(io.LimitReader(outR, int64(stdoutCap)+1))
		if len(raw) > stdoutCap {
			killGroup()
			ch <- drainOut{overflow: true}
			return
		}
		ch <- drainOut{data: raw}
	}(outCh)
	go func(ch chan<- drainOut) {
		if captureStderr {
			raw, _ := io.ReadAll(io.LimitReader(errR, int64(stderrCap)+1))
			if len(raw) > stderrCap {
				killGroup()
				ch <- drainOut{overflow: true}
				return
			}
			ch <- drainOut{data: raw}
			return
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(errR, int64(stderrCap)+1))
		if n > int64(stderrCap) {
			killGroup()
			ch <- drainOut{overflow: true}
			return
		}
		ch <- drainOut{}
	}(errCh)
	go func(ch chan<- error) { ch <- cmd.Wait() }(waitCh)

	var waitErr error
	var outRes drainOut
	var errRes drainOut
	exited, outDone, errDone := false, false, false
	timedOut := false
	for !exited || !outDone || !errDone {
		select {
		case waitErr = <-waitCh:
			exited = true
			waitCh = nil
			killGroup()
		case outRes = <-outCh:
			outDone = true
			outCh = nil
		case errRes = <-errCh:
			errDone = true
			errCh = nil
		case <-ctx.Done():
			timedOut = true
			killGroup()
			goto drain
		}
	}
drain:
	killGroup()
	if !exited || !outDone || !errDone {
		grace := time.NewTimer(effectiveTeardownGrace(teardownDeadline, hooks.teardownGraceOverride))
		for !exited || !outDone || !errDone {
			select {
			case waitErr = <-waitCh:
				exited = true
				waitCh = nil
				killGroup()
			case outRes = <-outCh:
				outDone = true
				outCh = nil
			case errRes = <-errCh:
				errDone = true
				errCh = nil
			case <-grace.C:
				_ = outR.Close()
				_ = errR.Close()
				goto doneDrain
			}
		}
		if !grace.Stop() {
			select {
			case <-grace.C:
			default:
			}
		}
	}
doneDrain:
	if outRes.overflow {
		return nil, "response_too_large"
	}
	if errRes.overflow {
		return nil, "stderr_overflow"
	}
	if timedOut {
		return nil, "probe_timeout"
	}
	if !exited || !outDone || !errDone || waitErr != nil {
		return nil, "exec_failed"
	}
	if captureStderr && len(errRes.data) > 0 {
		if len(outRes.data) == 0 {
			return errRes.data, ""
		}
		combined := make([]byte, 0, len(outRes.data)+1+len(errRes.data))
		combined = append(combined, outRes.data...)
		combined = append(combined, '\n')
		combined = append(combined, errRes.data...)
		return combined, ""
	}
	return outRes.data, ""
}

// prepareQuotaExec invokes providerquota.Dispatch, validates plan invariants,
// revalidates the executable against ProtectedRoots, and verifies continuous
// (dev, ino) identity when expectedID is supplied (SPEC-006 CR-USAGE-004 #5).
func prepareQuotaExec(
	sys agentic.System,
	req providerquota.Request,
	roots *ProtectedRoots,
	childEnv []string,
	expectedID *fileIdentity,
) (*authorizedQuotaExec, *providerquota.QuotaRecord, error) {
	dispatched, err := providerquota.Dispatch(sys, req)
	if err != nil {
		return nil, nil, err
	}
	if dispatched.Plan == nil {
		return nil, dispatched.Record, nil
	}
	plan := *dispatched.Plan
	if !plan.Ready {
		reason := strings.TrimSpace(plan.RefusalReason)
		if reason == "" {
			reason = "plan_not_ready"
		}
		return nil, nil, providerquota.Refuse(reason)
	}
	if plan.Parse == nil {
		return nil, nil, providerquota.Refuse("exec_failed")
	}
	if plan.CwdPolicy != providerquota.ScratchCwd {
		return nil, nil, providerquota.Refuse("exec_failed")
	}
	if !filepath.IsAbs(plan.Binary) {
		return nil, nil, providerquota.Refuse("binary_evidence_invalid")
	}
	if len(plan.AfterInitialize) > 0 && (!plan.HoldStdinOpen || plan.Complete == nil) {
		return nil, nil, providerquota.Refuse("exec_failed")
	}

	rechecked, err := providerquota.ResolveBinary(
		providerquota.Request{Env: req.Env, ForbiddenRoots: roots.AllForBinary()},
		providerquota.BinarySpec{Name: plan.Binary},
		providerquota.NativeBinaryFS{},
	)
	if err != nil {
		return nil, nil, err
	}
	phys, gotID, err := resolveCheckedExecutable(rechecked, roots)
	if err != nil {
		return nil, nil, err
	}
	if expectedID != nil && gotID != *expectedID {
		return nil, nil, providerquota.Refuse("binary_evidence_invalid")
	}
	return &authorizedQuotaExec{
		plan:           plan,
		physicalBinary: phys,
		expectedID:     gotID,
		roots:          roots,
		childEnv:       childEnv,
	}, nil, nil
}

var errPrematureStdoutReadable = errors.New("premature stdout readable before write")

type stdinWriteReq struct {
	data                []byte
	pollBeforeWrite     *os.File
	onBeforeKernelWrite func()
	ack                 chan error
}

type rpcState int

const (
	rpcWaitInit rpcState = iota
	rpcWaitQuery
	rpcDone
	rpcAborted
	rpcPrematureEnd
	rpcProtoErr
)

type parsedRPCLine struct {
	isResponse bool
	id         int
	hasResult  bool
	hasError   bool
	malformed  bool
}

// decodeStrictJSONObject parses a single JSON object via streaming tokens so
// both exact duplicate keys and Unicode case-folded collisions matching Go's
// encoding/json struct decoder (such as {"code":123,"Code":401} or
// {"result":{},"re\u017fult":null} via strings.EqualFold) are detected before
// downstream parsing. Also reports dupID whenever any key folding to "id"
// appears more than once (including {"id":1,"id":null}).
func decodeStrictJSONObject(raw []byte) (map[string]json.RawMessage, bool, bool, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, false, false, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim || delim != '{' {
		return nil, false, false, false
	}
	out := make(map[string]json.RawMessage)
	seenKeys := make([]string, 0, 8)
	dupFolded := false
	idCount := 0
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, dupFolded, idCount > 1, false
		}
		key, isStr := ktok.(string)
		if !isStr {
			return nil, dupFolded, idCount > 1, false
		}
		if strings.EqualFold(key, "id") {
			idCount++
		}
		if len(seenKeys) >= 256 {
			return nil, true, idCount > 1, false
		}
		for _, prev := range seenKeys {
			if strings.EqualFold(prev, key) {
				dupFolded = true
				break
			}
		}
		seenKeys = append(seenKeys, key)
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, dupFolded, idCount > 1, false
		}
		out[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, dupFolded, idCount > 1, false
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, dupFolded, idCount > 1, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, dupFolded, idCount > 1, false
	}
	return out, dupFolded, idCount > 1, true
}

// inspectRPCLine validates a complete JSONL line from a two-phase JSON-RPC
// quota server. Valid notifications (id == nil) are ignored; response frames
// must have exact lowercase keys with no Unicode case-folded duplicates, id in
// {1, 2}, strictly result XOR error, and well-formed error objects carrying an
// exact lowercase integer "code".
func inspectRPCLine(line []byte) parsedRPCLine {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return parsedRPCLine{}
	}
	raw, dupFolded, dupID, ok := decodeStrictJSONObject(trimmed)
	if !ok {
		if dupID {
			return parsedRPCLine{isResponse: true, malformed: true}
		}
		return parsedRPCLine{}
	}
	// Reject duplicate "id" keys (e.g. {"id":1,"id":null}) BEFORE notification classification!
	if dupID {
		return parsedRPCLine{isResponse: true, malformed: true}
	}
	sawAnyNonNullID := false
	hasNonExactID := false
	for k, v := range raw {
		if strings.EqualFold(k, "id") && !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			sawAnyNonNullID = true
			if k != "id" {
				hasNonExactID = true
			}
		}
	}
	if !sawAnyNonNullID {
		return parsedRPCLine{}
	}
	if hasNonExactID || dupFolded {
		return parsedRPCLine{isResponse: true, malformed: true}
	}
	rawID, hasID := raw["id"]
	if !hasID || bytes.Equal(bytes.TrimSpace(rawID), []byte("null")) {
		return parsedRPCLine{}
	}
	var id int
	if err := json.Unmarshal(rawID, &id); err != nil {
		return parsedRPCLine{isResponse: true, malformed: true}
	}
	for k := range raw {
		if (strings.EqualFold(k, "result") && k != "result") || (strings.EqualFold(k, "error") && k != "error") {
			return parsedRPCLine{isResponse: true, id: id, malformed: true}
		}
	}
	rawRes, hasResKey := raw["result"]
	rawErr, hasErrKey := raw["error"]
	// Enforce strict key exclusivity (result XOR error) — including rejecting
	// {"result":{},"error":null} where both keys are present!
	if hasResKey == hasErrKey {
		return parsedRPCLine{isResponse: true, id: id, malformed: true}
	}
	if hasErrKey {
		trimmedErr := bytes.TrimSpace(rawErr)
		if len(trimmedErr) == 0 || trimmedErr[0] != '{' {
			return parsedRPCLine{isResponse: true, id: id, malformed: true}
		}
		// Require exact lowercase "code" key with zero exact or Unicode
		// case-folded duplicate members (rejecting {"code":123,"Code":401}).
		errMap, errDupFolded, _, errOK := decodeStrictJSONObject(trimmedErr)
		if !errOK || errDupFolded {
			return parsedRPCLine{isResponse: true, id: id, malformed: true}
		}
		for k := range errMap {
			if strings.EqualFold(k, "code") && k != "code" {
				return parsedRPCLine{isResponse: true, id: id, malformed: true}
			}
		}
		rawCode, hasCode := errMap["code"]
		if !hasCode || bytes.Equal(bytes.TrimSpace(rawCode), []byte("null")) {
			return parsedRPCLine{isResponse: true, id: id, malformed: true}
		}
		var code int
		if err := json.Unmarshal(rawCode, &code); err != nil {
			return parsedRPCLine{isResponse: true, id: id, malformed: true}
		}
		return parsedRPCLine{isResponse: true, id: id, hasError: true}
	}
	if len(bytes.TrimSpace(rawRes)) == 0 {
		return parsedRPCLine{isResponse: true, id: id, malformed: true}
	}
	return parsedRPCLine{
		isResponse: true,
		id:         id,
		hasResult:  true,
	}
}

func fdReadableNow(f *os.File) bool {
	if f == nil {
		return false
	}
	pfd := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}
	n, err := unix.Poll(pfd, 0)
	return err == nil && n > 0 && (pfd[0].Revents&(unix.POLLIN|unix.POLLHUP)) != 0
}

func isKilledBySIGKILL(waitErr error) bool {
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		return false
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
		return ws.Signaled() && ws.Signal() == syscall.SIGKILL
	}
	return false
}

// executeQuotaPlan runs one authorizedQuotaExec under a single-owner
// race-safe supervisor implementing SPEC-006 CR-USAGE-004 #5-#6.
func executeQuotaPlan(ctx context.Context, execObj *authorizedQuotaExec, callerTimeout time.Duration, scratchParent string, teardownDeadline time.Time, hooks execHooks) execOutcome {
	if execObj == nil {
		return execOutcome{refusal: "exec_failed"}
	}
	plan := execObj.plan
	effectiveTimeout := callerTimeout
	if plan.Timeout > 0 && (effectiveTimeout <= 0 || plan.Timeout < effectiveTimeout) {
		effectiveTimeout = plan.Timeout
	}
	if effectiveTimeout <= 0 {
		effectiveTimeout = DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, effectiveTimeout)
	defer cancel()
	if err := runCtx.Err(); err != nil {
		return execOutcome{refusal: "probe_timeout"}
	}

	if hooks.beforeExecReverify != nil {
		hooks.beforeExecReverify(execObj.physicalBinary)
	}
	// Reverify executable (dev, ino) immediately before spawning.
	curID, err := statRegularExecutable(execObj.physicalBinary)
	if err != nil {
		return execOutcome{refusal: providerquota.Reason(err)}
	}
	if curID != execObj.expectedID {
		return execOutcome{refusal: "binary_evidence_invalid"}
	}

	scratchDir, err := makeVerifiedScratchDir(scratchParent, execObj.roots)
	if err != nil {
		return execOutcome{refusal: providerquota.Reason(err)}
	}
	defer removeScratchDirBounded(scratchDir, teardownDeadline, hooks.beforeScratchCleanup)

	cmd := exec.Command(execObj.physicalBinary, plan.Argv...)
	cmd.Dir = scratchDir
	cmd.Env = nonNilSlice(execObj.childEnv)
	cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}

	useStdin := len(plan.Stdin) > 0 || plan.HoldStdinOpen
	var stdinR, stdinW *os.File
	if useStdin {
		stdinR, stdinW, err = os.Pipe()
		if err != nil {
			return execOutcome{refusal: "exec_failed"}
		}
		cmd.Stdin = stdinR
	} else {
		cmd.Stdin = nil
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		if useStdin {
			_ = stdinR.Close()
			_ = stdinW.Close()
		}
		return execOutcome{refusal: "exec_failed"}
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		if useStdin {
			_ = stdinR.Close()
			_ = stdinW.Close()
		}
		_ = outR.Close()
		_ = outW.Close()
		return execOutcome{refusal: "exec_failed"}
	}

	closePreStart := func() {
		if useStdin {
			_ = stdinR.Close()
			_ = stdinW.Close()
		}
		_ = outR.Close()
		_ = outW.Close()
		_ = errR.Close()
		_ = errW.Close()
	}
	cmd.Stdout = outW
	cmd.Stderr = errW

	if hooks.beforeStart != nil {
		hooks.beforeStart()
	}
	if err := runCtx.Err(); err != nil {
		closePreStart()
		return execOutcome{refusal: "probe_timeout"}
	}
	if err := cmd.Start(); err != nil {
		closePreStart()
		return execOutcome{refusal: "exec_failed"}
	}
	// Close child ends in parent immediately.
	if useStdin {
		_ = stdinR.Close()
	}
	_ = outW.Close()
	_ = errW.Close()

	var closeStdinOnce sync.Once
	closeStdin := func() {
		if useStdin {
			closeStdinOnce.Do(func() {
				_ = stdinW.Close()
			})
		}
	}
	defer func() {
		closeStdin()
		_ = outR.Close()
		_ = errR.Close()
	}()

	pgid := cmd.Process.Pid
	killGroup := func() {
		if pgid > 0 {
			_ = unix.Kill(-pgid, unix.SIGKILL)
		}
	}

	// Single-owner stdin writer goroutine with explicit supervisor-owned
	// terminal shutdown state preventing any send-on-closed-channel panic.
	var stdinReqCh chan stdinWriteReq
	var stdinDoneCh chan struct{}
	stdinDone := !useStdin
	stdinClosed := !useStdin
	if useStdin {
		stdinReqCh = make(chan stdinWriteReq, 2)
		stdinDoneCh = make(chan struct{})
		go func(done chan<- struct{}) {
			defer close(done)
			for req := range stdinReqCh {
				if req.onBeforeKernelWrite != nil {
					req.onBeforeKernelWrite()
				}
				// Verify no premature stdout bytes arrived in the interval
				// immediately preceding the kernel stdin write.
				if req.pollBeforeWrite != nil && fdReadableNow(req.pollBeforeWrite) {
					req.ack <- errPrematureStdoutReadable
					continue
				}
				_, werr := writeAll(stdinW, req.data)
				req.ack <- werr
				if werr != nil {
					closeStdin()
					return
				}
			}
			closeStdin()
		}(stdinDoneCh)
	}
	var closeStdinReqOnce sync.Once
	stopStdinWriter := func() {
		if useStdin && !stdinClosed {
			stdinClosed = true
			closeStdinReqOnce.Do(func() {
				close(stdinReqCh)
			})
		}
	}
	writeStdinSync := func(data []byte, pollBeforeWrite *os.File, onBeforeKernelWrite func()) error {
		if len(data) == 0 {
			return nil
		}
		if stdinClosed {
			return os.ErrClosed
		}
		ack := make(chan error, 1)
		select {
		case stdinReqCh <- stdinWriteReq{
			data:                data,
			pollBeforeWrite:     pollBeforeWrite,
			onBeforeKernelWrite: onBeforeKernelWrite,
			ack:                 ack,
		}:
		case <-runCtx.Done():
			return runCtx.Err()
		}
		select {
		case err := <-ack:
			return err
		case <-runCtx.Done():
			closeStdin()
			return runCtx.Err()
		}
	}

	isHandshake := plan.HoldStdinOpen && len(plan.AfterInitialize) > 0

	type stdoutLineEvt struct {
		line           []byte
		snapshotEnd    int    // O(1) offset into completeAll (avoids quadratic per-line copies)
		snapshot       []byte // populated only for non-handshake plan.Complete callbacks
		readPhase      rpcState
		parkedSync     bool     // true when reader is parked waiting on readerCtrlCh after id=1 result
		prematureLines [][]byte // any additional complete lines already present in the same read batch as id=1
	}
	type stdoutFinal struct {
		data     []byte
		complete []byte
		overflow bool
	}
	type readerCtrlKind int
	const (
		ctrlResume readerCtrlKind = iota
		ctrlDrainReady
	)
	type readerCtrl struct {
		kind     readerCtrlKind
		newPhase rpcState
	}
	type drainReply struct {
		lines    []stdoutLineEvt
		eof      bool
		overflow bool
		allData  []byte
		complete []byte
	}
	lineEvtCh := make(chan stdoutLineEvt)
	readerCtrlCh := make(chan readerCtrl)
	drainReplyCh := make(chan drainReply, 1)
	stdoutDoneCh := make(chan stdoutFinal, 1)
	stopStdoutCh := make(chan struct{})
	var stopStdoutOnce sync.Once
	stopStdout := func() { stopStdoutOnce.Do(func() { close(stopStdoutCh) }) }

	// Single-owner stdout reader goroutine with O(N) transcript offsets,
	// per-line start-phase latching, and write-ack-synchronized handshake gating.
	go func(outDone chan<- stdoutFinal) {
		var all bytes.Buffer
		var completeAll bytes.Buffer
		var pending bytes.Buffer
		buf := make([]byte, 4096)
		drainBuf := make([]byte, 4096)
		phase := rpcWaitInit
		inLine := false
		lineStartPhase := rpcWaitInit
		stdoutFinished := false

		finishStdout := func(res stdoutFinal) {
			if stdoutFinished {
				return
			}
			stdoutFinished = true
			if hooks.holdTeardownDrain != nil {
				<-hooks.holdTeardownDrain
			}
			outDone <- res
		}

		// consumeChunk appends chunk with batchPhase latched onto any newly
		// starting line (preserving an earlier start phase across split batches).
		var consumeChunk func(chunk []byte, batchPhase rpcState, emitEvents bool) []stdoutLineEvt
		consumeChunk = func(chunk []byte, batchPhase rpcState, emitEvents bool) []stdoutLineEvt {
			var drained []stdoutLineEvt
			all.Write(chunk)
			if !plan.HoldStdinOpen {
				return nil
			}
			for i := 0; i < len(chunk); i++ {
				b := chunk[i]
				if !inLine {
					inLine = true
					lineStartPhase = batchPhase
				}
				pending.WriteByte(b)
				if b == '\n' {
					line := append([]byte(nil), pending.Bytes()...)
					pending.Reset()
					inLine = false
					completeAll.Write(line)
					evt := stdoutLineEvt{
						line:        line,
						snapshotEnd: completeAll.Len(),
						readPhase:   lineStartPhase,
					}
					if !isHandshake && plan.Complete != nil {
						evt.snapshot = append([]byte(nil), completeAll.Bytes()...)
					}
					if emitEvents {
						// Park reader synchronously after emitting a valid id=1 result
						// in rpcWaitInit so phase advances ONLY after AfterInitialize
						// write acknowledgement completes.
						park := false
						if isHandshake && phase == rpcWaitInit && lineStartPhase == rpcWaitInit {
							p := inspectRPCLine(line)
							if p.isResponse && !p.malformed && p.id == 1 && p.hasResult {
								park = true
								if i+1 < len(chunk) {
									for _, rb := range chunk[i+1:] {
										if !inLine {
											inLine = true
											lineStartPhase = batchPhase
										}
										pending.WriteByte(rb)
										if rb == '\n' {
											rl := append([]byte(nil), pending.Bytes()...)
											pending.Reset()
											inLine = false
											completeAll.Write(rl)
											evt.prematureLines = append(evt.prematureLines, rl)
										}
									}
									i = len(chunk)
								}
							}
						}
						evt.parkedSync = park
						if hooks.delayLineEvtEmit != nil {
							select {
							case <-hooks.delayLineEvtEmit:
							case <-stopStdoutCh:
							}
						}
						select {
						case lineEvtCh <- evt:
						case <-stopStdoutCh:
							park = false
						}
						for park {
							select {
							case ctrl := <-readerCtrlCh:
								if ctrl.kind == ctrlResume {
									phase = ctrl.newPhase
									park = false
								} else if ctrl.kind == ctrlDrainReady {
									dn, derr := outR.Read(drainBuf)
									if dn > 0 {
										if all.Len()+dn > MaxQuotaStdoutBytes {
											killGroup()
											drainReplyCh <- drainReply{overflow: true}
											finishStdout(stdoutFinal{overflow: true})
											return nil
										}
										dLines := consumeChunk(drainBuf[:dn], phase, false)
										if derr != nil {
											allCopy := append([]byte(nil), all.Bytes()...)
											compCopy := append([]byte(nil), completeAll.Bytes()...)
											drainReplyCh <- drainReply{lines: dLines, eof: true, allData: allCopy, complete: compCopy}
											finishStdout(stdoutFinal{data: allCopy, complete: compCopy})
											return nil
										}
										drainReplyCh <- drainReply{lines: dLines}
									} else if derr != nil {
										allCopy := append([]byte(nil), all.Bytes()...)
										compCopy := append([]byte(nil), completeAll.Bytes()...)
										drainReplyCh <- drainReply{eof: true, allData: allCopy, complete: compCopy}
										finishStdout(stdoutFinal{data: allCopy, complete: compCopy})
										return nil
									} else {
										drainReplyCh <- drainReply{}
									}
								}
							case <-stopStdoutCh:
								park = false
							}
						}
					} else {
						drained = append(drained, evt)
					}
				}
			}
			return drained
		}

		for {
			n, rerr := outR.Read(buf)
			if n > 0 {
				if all.Len()+n > MaxQuotaStdoutBytes {
					killGroup()
					finishStdout(stdoutFinal{overflow: true})
					return
				}
				batchPhase := phase
				consumeChunk(buf[:n], batchPhase, true)
				if stdoutFinished {
					return
				}
			}
			if rerr != nil {
				finishStdout(stdoutFinal{
					data:     append([]byte(nil), all.Bytes()...),
					complete: append([]byte(nil), completeAll.Bytes()...),
				})
				return
			}
		}
	}(stdoutDoneCh)

	// Single-owner stderr discard-and-flood-cap goroutine.
	stderrDoneCh := make(chan bool, 1)
	go func(errDone chan<- bool) {
		n, _ := io.Copy(io.Discard, io.LimitReader(errR, MaxQuotaStderrDrainBytes+1))
		if n > MaxQuotaStderrDrainBytes {
			killGroup()
			errDone <- true
			return
		}
		errDone <- false
	}(stderrDoneCh)

	waitCh := make(chan error, 1)
	go func(wCh chan<- error) { wCh <- cmd.Wait() }(waitCh)

	// Send initial stdin bytes (closing immediately when !HoldStdinOpen).
	var initialWriteErr error
	if len(plan.Stdin) > 0 {
		initialWriteErr = writeStdinSync(plan.Stdin, nil, nil)
	}
	if !plan.HoldStdinOpen {
		stopStdinWriter()
	}

	var (
		waitErr            error
		exited             bool
		stdoutDone         bool
		stderrDone         bool
		stdoutFinalRes     stdoutFinal
		stderrOverflow     bool
		timedOut           bool
		protoErr           bool
		prematureEOF       bool
		completed          bool
		id1Aborted         bool
		supervisorKilled   bool
		spontaneousNonZero bool
		completedEnd       int
		completedSnapshot  []byte
		state              = rpcWaitInit
		graceTimer         *time.Timer
		graceCh            <-chan time.Time
	)
	armGrace := func(d time.Duration) {
		if graceTimer != nil {
			if !graceTimer.Stop() {
				select {
				case <-graceTimer.C:
				default:
				}
			}
		}
		graceTimer = time.NewTimer(d)
		graceCh = graceTimer.C
	}
	stopGrace := func() {
		if graceTimer != nil {
			if !graceTimer.Stop() {
				select {
				case <-graceTimer.C:
				default:
				}
			}
			graceTimer = nil
			graceCh = nil
		}
	}
	defer stopGrace()

	resumeReader := func(nextPhase rpcState) {
		select {
		case readerCtrlCh <- readerCtrl{kind: ctrlResume, newPhase: nextPhase}:
		case <-stopStdoutCh:
		}
	}

	handleCompleteLine := func(evt stdoutLineEvt) {
		if isHandshake {
			parsed := inspectRPCLine(evt.line)
			if !parsed.isResponse {
				if evt.parkedSync {
					resumeReader(state)
				}
				return
			}
			if parsed.malformed || (parsed.id != 1 && parsed.id != 2) {
				state = rpcProtoErr
				protoErr = true
				closeStdin()
				stopStdinWriter()
				supervisorKilled = true
				killGroup()
				stopStdout()
				return
			}
			switch state {
			case rpcWaitInit:
				if parsed.id != 1 {
					// Premature id == 2 before initialize completed.
					state = rpcProtoErr
					protoErr = true
					closeStdin()
					stopStdinWriter()
					supervisorKilled = true
					killGroup()
					stopStdout()
					return
				}
				if parsed.hasError {
					state = rpcAborted
					id1Aborted = true
					completedEnd = evt.snapshotEnd
					closeStdin()
					stopStdinWriter()
					armGrace(id1AbortGrace)
					if evt.parkedSync {
						resumeReader(rpcAborted)
					}
					return
				}
				// id == 1 result: first reject any premature response frames that
				// arrived in the SAME read batch as id=1 (before AfterInitialize)!
				for _, pl := range evt.prematureLines {
					if inspectRPCLine(pl).isResponse {
						state = rpcProtoErr
						protoErr = true
						closeStdin()
						stopStdinWriter()
						supervisorKilled = true
						killGroup()
						stopStdout()
						return
					}
				}
				// Next drain any premature bytes already readable in outR while the
				// reader is parked in rpcWaitInit, and retry if stdinWriter detects
				// bytes arriving immediately before the kernel write!
				if hooks.beforeAfterInitWrite != nil {
					hooks.beforeAfterInitWrite()
				}
				drainReadyPreWrite := func() (done bool) {
					if !evt.parkedSync {
						return false
					}
					for fdReadableNow(outR) {
						select {
						case readerCtrlCh <- readerCtrl{kind: ctrlDrainReady}:
						case <-runCtx.Done():
							timedOut = true
							if !exited {
								supervisorKilled = true
							}
							killGroup()
							stopStdout()
							return true
						case <-stopStdoutCh:
							return true
						}
						var reply drainReply
						select {
						case reply = <-drainReplyCh:
						case <-runCtx.Done():
							timedOut = true
							if !exited {
								supervisorKilled = true
							}
							killGroup()
							stopStdout()
							return true
						case <-stopStdoutCh:
							return true
						}
						if reply.overflow {
							stdoutFinalRes = stdoutFinal{overflow: true}
							stdoutDone = true
							stdoutDoneCh = nil
							stopStdout()
							return true
						}
						for _, dEvt := range reply.lines {
							dp := inspectRPCLine(dEvt.line)
							if dp.isResponse {
								state = rpcProtoErr
								protoErr = true
								closeStdin()
								stopStdinWriter()
								supervisorKilled = true
								killGroup()
								stopStdout()
								return true
							}
						}
						if reply.eof {
							stdoutFinalRes = stdoutFinal{data: reply.allData, complete: reply.complete}
							stdoutDone = true
							stdoutDoneCh = nil
							prematureEOF = true
							state = rpcPrematureEnd
							closeStdin()
							stopStdinWriter()
							armGrace(100 * time.Millisecond)
							return true
						}
						if len(reply.lines) == 0 && !fdReadableNow(outR) {
							break
						}
					}
					return false
				}

				kernelWriteHook := hooks.onBeforeAfterInitKernelWrite
				for {
					if drainReadyPreWrite() {
						return
					}
					var pollFile *os.File
					if evt.parkedSync {
						pollFile = outR
					}
					werr := writeStdinSync(plan.AfterInitialize, pollFile, kernelWriteHook)
					kernelWriteHook = nil // fire test barrier at most once
					if errors.Is(werr, errPrematureStdoutReadable) {
						// Premature stdout bytes arrived between our last poll and the
						// kernel stdin write: loop to drain and classify under rpcWaitInit!
						continue
					}
					if werr != nil {
						if errors.Is(werr, context.DeadlineExceeded) || errors.Is(werr, context.Canceled) {
							timedOut = true
							closeStdin()
							stopStdinWriter()
							supervisorKilled = true
							killGroup()
							stopStdout()
							return
						}
						// Child closed stdin / exited prematurely before receiving
						// AfterInitialize: record terminal prematureEOF state.
						state = rpcPrematureEnd
						prematureEOF = true
						closeStdin()
						stopStdinWriter()
						armGrace(100 * time.Millisecond)
						if evt.parkedSync {
							resumeReader(rpcPrematureEnd)
						}
						return
					}
					break
				}
				state = rpcWaitQuery
				if evt.parkedSync {
					resumeReader(rpcWaitQuery)
				}
			case rpcWaitQuery:
				if parsed.id != 2 || evt.readPhase != rpcWaitQuery {
					// Duplicate id == 1 OR premature id == 2 whose first byte arrived
					// before AfterInitialize write acknowledgement!
					state = rpcProtoErr
					protoErr = true
					closeStdin()
					stopStdinWriter()
					supervisorKilled = true
					killGroup()
					stopStdout()
					return
				}
				state = rpcDone
				completed = true
				completedEnd = evt.snapshotEnd
				closeStdin()
				stopStdinWriter()
				armGrace(completeGrace)
			case rpcDone:
				// Duplicate response after completion -> protocol error.
				state = rpcProtoErr
				protoErr = true
				completed = false
				supervisorKilled = true
				killGroup()
				stopStdout()
			case rpcPrematureEnd:
				// Already terminating on premature EOF/EPIPE; never issue new writes.
				if evt.parkedSync {
					resumeReader(rpcPrematureEnd)
				}
			case rpcAborted:
				// Duplicate/extra response frame after id=1 abort -> protocol error!
				state = rpcProtoErr
				protoErr = true
				id1Aborted = false
				closeStdin()
				stopStdinWriter()
				supervisorKilled = true
				killGroup()
				stopStdout()
			}
			return
		}
		if plan.HoldStdinOpen && plan.Complete != nil && !completed {
			if plan.Complete(evt.snapshot) {
				completed = true
				completedSnapshot = evt.snapshot
				closeStdin()
				stopStdinWriter()
				armGrace(completeGrace)
			}
		}
	}

	if initialWriteErr != nil && plan.HoldStdinOpen {
		if errors.Is(initialWriteErr, context.DeadlineExceeded) || errors.Is(initialWriteErr, context.Canceled) {
			timedOut = true
		}
		closeStdin()
		stopStdinWriter()
		supervisorKilled = true
		killGroup()
	}

	// Main supervisor event loop.
observe:
	for !exited || !stdoutDone || !stderrDone || !stdinDone {
		select {
		case evt := <-lineEvtCh:
			handleCompleteLine(evt)
			if protoErr || timedOut || stdoutFinalRes.overflow {
				break observe
			}
		case waitErr = <-waitCh:
			exited = true
			waitCh = nil
			if !supervisorKilled && waitErr != nil {
				spontaneousNonZero = true
			}
			closeStdin()
			stopStdinWriter()
			killGroup()
			if hooks.onWaitChReceived != nil {
				hooks.onWaitChReceived()
			}
		case stdoutFinalRes = <-stdoutDoneCh:
			stdoutDone = true
			stdoutDoneCh = nil
			if stdoutFinalRes.overflow {
				break observe
			}
			// Premature EOF on a HoldStdinOpen handshake before completion is
			// terminal: record prematureEOF so a subsequent deadline during the
			// 100ms exit window never overrides it with probe_timeout.
			if plan.HoldStdinOpen && !completed && !id1Aborted {
				prematureEOF = true
				state = rpcPrematureEnd
				closeStdin()
				stopStdinWriter()
				armGrace(100 * time.Millisecond)
			}
		case stderrOverflow = <-stderrDoneCh:
			stderrDone = true
			stderrDoneCh = nil
			if stderrOverflow {
				break observe
			}
		case <-stdinDoneCh:
			stdinDone = true
			stdinDoneCh = nil
		case <-graceCh:
			if !exited {
				supervisorKilled = true
			}
			killGroup()
			break observe
		case <-runCtx.Done():
			if !completed && !id1Aborted && !prematureEOF {
				timedOut = true
			}
			if !exited {
				supervisorKilled = true
			}
			killGroup()
			break observe
		}
	}

	// Unconditional process-group teardown + confirmed reap and bounded drains.
	stopGrace()
	stopStdout()
	closeStdin()
	stopStdinWriter()
	killGroup()

	if !exited || !stdoutDone || !stderrDone || !stdinDone {
		grace := effectiveTeardownGrace(teardownDeadline, hooks.teardownGraceOverride)
		tg := time.NewTimer(grace)
	drainLoop:
		for !exited || !stdoutDone || !stderrDone || !stdinDone {
			select {
			case waitErr = <-waitCh:
				exited = true
				waitCh = nil
				if !supervisorKilled && waitErr != nil {
					spontaneousNonZero = true
				}
				killGroup()
			case stdoutFinalRes = <-stdoutDoneCh:
				stdoutDone = true
				stdoutDoneCh = nil
			case stderrOverflow = <-stderrDoneCh:
				stderrDone = true
				stderrDoneCh = nil
			case <-stdinDoneCh:
				stdinDone = true
				stdinDoneCh = nil
			case <-tg.C:
				_ = outR.Close()
				_ = errR.Close()
				closeStdin()
				break drainLoop
			}
		}
		if !tg.Stop() {
			select {
			case <-tg.C:
			default:
			}
		}
	}

	teardownIncomplete := !exited || !stdoutDone || !stderrDone || !stdinDone

	// Slice terminal handshake snapshot ONCE in O(N) using recorded byte offset.
	if isHandshake && completedEnd > 0 && len(completedSnapshot) == 0 {
		src := stdoutFinalRes.complete
		if len(src) == 0 {
			src = stdoutFinalRes.data
		}
		if completedEnd <= len(src) {
			completedSnapshot = src[:completedEnd]
		} else {
			completedSnapshot = src
		}
	}

	// Deterministic Built-In Outcome Precedence (SPEC-006 §3):
	// 1. response_too_large
	if stdoutFinalRes.overflow {
		return execOutcome{refusal: "response_too_large"}
	}
	// 2. stderr_overflow
	if stderrOverflow {
		return execOutcome{refusal: "stderr_overflow"}
	}
	// 3. JSON-RPC state-machine protocol error
	if protoErr {
		return execOutcome{refusal: "payload_invalid"}
	}
	// 4. Execution deadline / cancellation
	if timedOut {
		return execOutcome{refusal: "probe_timeout"}
	}
	// 5. Incomplete teardown MUST NEVER yield success
	if teardownIncomplete {
		return execOutcome{refusal: "exec_failed"}
	}
	// 6. Handshake id=1 error abort -> parser classifies unauthenticated vs rpc_error
	if id1Aborted {
		return execOutcome{stdout: completedSnapshot, id1Aborted: true, waitErr: waitErr}
	}
	// 7. HoldStdinOpen plans: require Completed; preserve spontaneous non-zero exits
	if plan.HoldStdinOpen {
		if completed {
			if spontaneousNonZero || (waitErr != nil && (!supervisorKilled || !isKilledBySIGKILL(waitErr))) {
				return execOutcome{stdout: completedSnapshot, waitErr: waitErr, refusal: "exec_failed"}
			}
			return execOutcome{stdout: completedSnapshot, completed: true}
		}
		if waitErr != nil {
			return execOutcome{stdout: stdoutFinalRes.data, waitErr: waitErr, refusal: "exec_failed"}
		}
		return execOutcome{stdout: stdoutFinalRes.data, refusal: "response_missing"}
	}
	// 8. Single-shot plans: non-zero exit NEVER yields ok
	if waitErr != nil {
		return execOutcome{stdout: stdoutFinalRes.data, waitErr: waitErr}
	}
	return execOutcome{stdout: stdoutFinalRes.data, completed: true}
}

func writeAll(w io.Writer, data []byte) (int, error) {
	total := 0
	for total < len(data) {
		n, err := w.Write(data[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// checkBoundedQuotaJSON enforces streaming structural limits BEFORE invoking
// plan.Parse / RouterProjection so shallow high-amplification payloads (such
// as a 900 KiB group description repeated across 64 buckets) or deep nesting
// fail closed without memory blowup (SPEC-006 CR-USAGE-004 #7).
func checkBoundedQuotaJSON(data []byte, isJSONL bool) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	totalTokens := 0
	if isJSONL {
		for _, rawLine := range bytes.Split(data, []byte{'\n'}) {
			line := bytes.TrimSpace(rawLine)
			if len(line) == 0 {
				continue
			}
			if err := checkSingleJSONBounds(line, &totalTokens); err != nil {
				return err
			}
		}
		return nil
	}
	return checkSingleJSONBounds(data, &totalTokens)
}

func checkSingleJSONBounds(raw []byte, totalTokens *int) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	depth := 0
	type frame struct {
		isArray bool
		count   int
	}
	stack := make([]frame, 0, maxQuotaJSONDepth)

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// Let the downstream parser produce its exact refusal reason for malformed JSON.
			return nil
		}
		*totalTokens++
		if *totalTokens > maxQuotaJSONTokens {
			return providerquota.Refuse("payload_invalid")
		}
		if len(stack) > 0 && stack[len(stack)-1].isArray {
			if delim, ok := tok.(json.Delim); !ok || delim != ']' {
				stack[len(stack)-1].count++
				if stack[len(stack)-1].count > maxQuotaJSONArrayItems {
					return providerquota.Refuse("payload_invalid")
				}
			}
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				depth++
				if depth > maxQuotaJSONDepth {
					return providerquota.Refuse("payload_invalid")
				}
				stack = append(stack, frame{isArray: false})
			case '[':
				depth++
				if depth > maxQuotaJSONDepth {
					return providerquota.Refuse("payload_invalid")
				}
				stack = append(stack, frame{isArray: true})
			case '}', ']':
				depth--
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		case string:
			if len(t) > maxQuotaJSONStringBytes {
				return providerquota.Refuse("payload_invalid")
			}
		}
	}
	return nil
}
