package runtimeusage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/agy"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/claude"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/codex"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/muse"
	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"github.com/relux-works/curator-runtime-go/pkg/providerquota"
)

func makePrivateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	return dir
}

func writeStubScript(t *testing.T, dir, name, body string) (string, string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatalf("write stub %s: %v", name, err)
	}
	sum := sha256.Sum256([]byte(body))
	return p, hex.EncodeToString(sum[:])
}

func writeUserConfig(t *testing.T, curHome string, plugins map[string]any) {
	t.Helper()
	if err := os.MkdirAll(curHome, 0o700); err != nil {
		t.Fatalf("mkdir curator home: %v", err)
	}
	raw, err := json.Marshal(map[string]any{
		"schema_version": 12,
		"plugins":        plugins,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(curHome, "config.json"), raw, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
}

func findProvider(rep UsageReport, id string) (ProviderUsage, bool) {
	for _, p := range rep.Providers {
		if p.ID == id {
			return p, true
		}
	}
	return ProviderUsage{}, false
}

// --- 1. Physical ProtectedRoots, Env Isolation, Proxy & NO_PROXY (P0-1, P0-2, P1-1, P1-4, P1-5) ---

func TestProtectedRootsPhysicalLeafCollisionAndMuseDataRoots(t *testing.T) {
	base := makePrivateTempDir(t)
	home := filepath.Join(base, "home")
	realTarget := filepath.Join(base, "real-secret-dir")
	xdgData := filepath.Join(base, "xdg-data")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(realTarget, 0o700)
	_ = os.MkdirAll(filepath.Join(xdgData, "muse"), 0o700)

	// Leaf symlink: CODEX_HOME points to realTarget which ALSO holds curatorHome!
	codexLink := filepath.Join(base, "codex-link")
	if err := os.Symlink(realTarget, codexLink); err != nil {
		t.Fatal(err)
	}
	curHome := filepath.Join(realTarget, "curator")
	_ = os.MkdirAll(curHome, 0o700)

	env := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + home,
		"CODEX_HOME=" + codexLink,
		"XDG_DATA_HOME=" + xdgData,
	}
	roots, err := BuildProtectedRoots(env, curHome)
	if err != nil {
		t.Fatalf("BuildProtectedRoots: %v", err)
	}
	// Physical target collision MUST be caught!
	if col, err := roots.CollidesWithHarnessRoot(curHome); err != nil || !col {
		t.Fatalf("expected symlinked CODEX_HOME physical target collision with curatorHome, col=%v err=%v", col, err)
	}
	// Muse XDG_DATA_HOME/muse MUST be protected!
	if col, err := roots.CollidesWithHarnessRoot(filepath.Join(xdgData, "muse", "plugins", "bin")); err != nil || !col {
		t.Fatalf("expected XDG_DATA_HOME/muse collision, col=%v err=%v", col, err)
	}
	// End-to-end Run() MUST fail closed with protected_root exit 1 BEFORE reading B10 config!
	_, _, runErr := Run(context.Background(), Options{
		CuratorHome:      curHome,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              env,
	})
	var preErr *PreProbeError
	if !errors.As(runErr, &preErr) || preErr.Code != "protected_root" || preErr.ExitCode != 1 {
		t.Fatalf("expected PreProbeError protected_root exit 1, got %v", runErr)
	}

	// TMPDIR inside ~/.claude MUST fail closed!
	cleanCur := filepath.Join(base, "clean-curator")
	_ = os.MkdirAll(cleanCur, 0o700)
	claudeDir := filepath.Join(home, ".claude")
	_ = os.MkdirAll(claudeDir, 0o700)
	_, _, runErr = Run(context.Background(), Options{
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + claudeDir},
	})
	if !errors.As(runErr, &preErr) || preErr.Code != "protected_root" {
		t.Fatalf("expected TMPDIR inside ~/.claude rejected with protected_root, got %v", runErr)
	}

	// Ancestor symlink target pointing into a protected harness root -> refused with 0 exec!
	ancLink := filepath.Join(base, "anc-link")
	if err := os.Symlink(claudeDir, ancLink); err != nil {
		t.Fatal(err)
	}
	ancSub := filepath.Join(ancLink, "nested", "curator")
	_ = os.MkdirAll(ancSub, 0o700)
	_, _, runErr = Run(context.Background(), Options{
		CuratorHome:      ancSub,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + home},
	})
	if !errors.As(runErr, &preErr) || preErr.Code != "protected_root" || preErr.ExitCode != 1 {
		t.Fatalf("expected ancestor symlink collision rejected protected_root, got %v", runErr)
	}

	// Staging path (.plugin-exec) symlinked into a protected harness root -> refused BEFORE B10 / 0 exec!
	stageCur := filepath.Join(base, "stage-cur")
	_ = os.MkdirAll(stageCur, 0o700)
	if err := os.Symlink(claudeDir, filepath.Join(stageCur, ".plugin-exec")); err != nil {
		t.Fatal(err)
	}
	_, _, runErr = Run(context.Background(), Options{
		CuratorHome:      stageCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + home},
	})
	if !errors.As(runErr, &preErr) || preErr.Code != "protected_root" || preErr.ExitCode != 1 {
		t.Fatalf("expected .plugin-exec staging collision rejected protected_root, got %v", runErr)
	}

	// Missing harness home (~/.codex does not exist yet on disk): lexical root MUST STILL block collisions!
	missingHome := filepath.Join(base, "missing-home")
	_ = os.MkdirAll(missingHome, 0o700)
	missingCodex := filepath.Join(missingHome, ".codex")
	rootsMissing, err := BuildProtectedRoots([]string{"PATH=/usr/bin:/bin", "HOME=" + missingHome}, cleanCur)
	if err != nil {
		t.Fatalf("BuildProtectedRoots missing home: %v", err)
	}
	if col, cerr := rootsMissing.CollidesWithHarnessRoot(filepath.Join(missingCodex, "bin", "tool")); cerr != nil || !col {
		t.Fatalf("expected missing ~/.codex lexical root collision, col=%v err=%v", col, cerr)
	}

	// Cross-harness collision & protected PATH segment filtering (SPEC-006 CR-USAGE-004):
	// 1. All-protected PATH (only ~/.claude) -> MUST fail closed with protected_root and 0 exec!
	crossMarker := filepath.Join(base, "cross-ran")
	writeStubScript(t, claudeDir, "codex", fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 0\n", crossMarker))
	repCrossAllProt, _, err := Run(context.Background(), Options{
		Harness:          "codex_cli",
		Timeout:          5 * time.Second,
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=" + claudeDir, "HOME=" + home},
	})
	if err != nil {
		t.Fatalf("Run all-protected PATH: %v", err)
	}
	if r, ok := findProvider(repCrossAllProt, "codex"); !ok || r.Status != StatusError || r.ErrorCode != "protected_root" {
		t.Fatalf("expected all-protected PATH rejected protected_root, got %+v", repCrossAllProt.Providers)
	}
	if _, err := os.Stat(crossMarker); !os.IsNotExist(err) {
		t.Fatalf("cross-harness binary inside ~/.claude must never execute")
	}

	// 2. Inherited seat PATH prepending $ANTIGRAVITY_APP_DATA_DIR/bin (and ~/.claude) before
	// clean bin dir -> protected segments skipped with 0 touch/exec, clean codex resolves ok!
	agyAppData := filepath.Join(base, "seat-antigravity-cli")
	agySeatBin := filepath.Join(agyAppData, "bin")
	_ = os.MkdirAll(agySeatBin, 0o700)
	seatDecoyMarker := filepath.Join(base, "seat-decoy-ran")
	writeStubScript(t, agySeatBin, "codex", fmt.Sprintf("#!/bin/sh\n: > %q\nexit 99\n", seatDecoyMarker))
	cleanSeatBin := filepath.Join(base, "clean-seat-bin")
	_ = os.MkdirAll(cleanSeatBin, 0o700)
	writeStubScript(t, cleanSeatBin, "codex", `#!/bin/sh
IFS= read -r l1
printf '{"id":1,"result":{"codexHome":"%s"}}\n' "$CODEX_HOME"
IFS= read -r l2
IFS= read -r l3
printf '{"id":2,"result":{"rateLimits":{"limitId":"codex","primary":{"usedPercent":12,"resetsAt":1893456000}}}}\n'
`)
	repSeatPath, _, err := Run(context.Background(), Options{
		Harness:          "codex_cli",
		Timeout:          10 * time.Second,
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env: []string{
			"PATH=" + agySeatBin + ":" + claudeDir + ":" + cleanSeatBin + ":/usr/bin:/bin",
			"HOME=" + home,
			"ANTIGRAVITY_APP_DATA_DIR=" + agyAppData,
		},
		Now: func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("Run inherited seat PATH: %v", err)
	}
	if r, ok := findProvider(repSeatPath, "codex"); !ok || r.Status != StatusOK || len(r.Windows) != 1 {
		t.Fatalf("expected inherited seat PATH with protected prefix to resolve clean codex ok, got %+v", repSeatPath.Providers)
	}
	if _, err := os.Stat(seatDecoyMarker); !os.IsNotExist(err) {
		t.Fatalf("decoy binary inside $ANTIGRAVITY_APP_DATA_DIR/bin must never execute")
	}
	if _, err := os.Stat(crossMarker); !os.IsNotExist(err) {
		t.Fatalf("decoy binary inside ~/.claude must never execute")
	}

	// 3. Explicit protected binary path / symlink from clean PATH into ~/.claude / protected
	// CODEX_MANAGED_PACKAGE_ROOT MUST STILL fail closed with protected_root and 0 exec!
	symBinDir := filepath.Join(base, "sym-into-claude-bin")
	_ = os.MkdirAll(symBinDir, 0o700)
	if err := os.Symlink(filepath.Join(claudeDir, "codex"), filepath.Join(symBinDir, "codex")); err != nil {
		t.Fatal(err)
	}
	repSymCross, _, err := Run(context.Background(), Options{
		Harness:          "codex_cli",
		Timeout:          5 * time.Second,
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=" + symBinDir + ":/usr/bin:/bin", "HOME=" + home},
	})
	if err != nil {
		t.Fatalf("Run symlink-into-protected-root: %v", err)
	}
	if r, ok := findProvider(repSymCross, "codex"); !ok || r.Status != StatusError || r.ErrorCode != "protected_root" {
		t.Fatalf("expected symlink from clean PATH into ~/.claude rejected protected_root, got %+v", repSymCross.Providers)
	}
	if _, err := os.Stat(crossMarker); !os.IsNotExist(err) {
		t.Fatalf("symlinked binary targeting ~/.claude must never execute")
	}
	repManagedRoot, _, err := Run(context.Background(), Options{
		Harness:          "codex_cli",
		Timeout:          5 * time.Second,
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=" + cleanSeatBin + ":/usr/bin:/bin", "HOME=" + home, "CODEX_MANAGED_PACKAGE_ROOT=" + claudeDir},
	})
	if err != nil {
		t.Fatalf("Run protected CODEX_MANAGED_PACKAGE_ROOT: %v", err)
	}
	if r, ok := findProvider(repManagedRoot, "codex"); !ok || r.Status != StatusError || r.ErrorCode != "protected_root" {
		t.Fatalf("expected protected CODEX_MANAGED_PACKAGE_ROOT rejected protected_root, got %+v", repManagedRoot.Providers)
	}

	// External vendor plugin binary inside protected harness root -> per-row protected_root with 0 exec!
	plugInRootMarker := filepath.Join(base, "plug-in-root-ran")
	pInRoot, sInRoot := writeStubScript(t, claudeDir, "plug-in-claude", fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 0\n", plugInRootMarker))
	plugCur := filepath.Join(base, "plug-cur")
	writeUserConfig(t, plugCur, map[string]any{
		"vendors": map[string]any{
			"evil-plug": map[string]any{"binary": pInRoot, "sha256": sInRoot},
		},
	})
	repPlugRoot, _, err := Run(context.Background(), Options{
		Vendor:           "evil-plug",
		Timeout:          5 * time.Second,
		CuratorHome:      plugCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + home},
	})
	if err != nil {
		t.Fatalf("Run plugin-in-root: %v", err)
	}
	if len(repPlugRoot.Providers) != 1 || repPlugRoot.Providers[0].Status != StatusError || repPlugRoot.Providers[0].ErrorCode != "protected_root" {
		t.Fatalf("expected plugin inside ~/.claude rejected protected_root, got %+v", repPlugRoot.Providers)
	}
	if _, err := os.Stat(plugInRootMarker); !os.IsNotExist(err) {
		t.Fatalf("plugin binary inside ~/.claude must never execute")
	}

	// Cross-harness home identity symlink: CODEX_HOME symlinked directly to ~/.claude MUST fail closed with 0 exec!
	cleanBinDir := filepath.Join(base, "clean-bin")
	_ = os.MkdirAll(cleanBinDir, 0o700)
	idCrossMarker := filepath.Join(base, "codex-id-cross-ran")
	writeStubScript(t, cleanBinDir, "codex", fmt.Sprintf("#!/bin/sh\n: > %q\nexit 0\n", idCrossMarker))
	codexToClaude := filepath.Join(base, "codex-to-claude")
	if err := os.Symlink(claudeDir, codexToClaude); err != nil {
		t.Fatal(err)
	}
	repIDCross, _, err := Run(context.Background(), Options{
		Harness:          "codex_cli",
		Timeout:          5 * time.Second,
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=" + cleanBinDir + ":/usr/bin:/bin", "HOME=" + home, "CODEX_HOME=" + codexToClaude},
	})
	if err != nil {
		t.Fatalf("Run cross-harness identity symlink: %v", err)
	}
	if r, ok := findProvider(repIDCross, "codex"); !ok || r.Status != StatusError || r.ErrorCode != "protected_root" {
		t.Fatalf("expected CODEX_HOME->~/.claude identity symlink rejected protected_root, got %+v", repIDCross.Providers)
	}
	if _, err := os.Stat(idCrossMarker); !os.IsNotExist(err) {
		t.Fatalf("codex with CODEX_HOME symlinked to ~/.claude must never execute")
	}

	// File-level B10 config leaf collisions:
	// 1. User config.json leaf symlinked into ~/.claude/config.json -> exit 1 protected_root BEFORE B10!
	cfgLeafCur := filepath.Join(base, "cfg-leaf-cur")
	_ = os.MkdirAll(cfgLeafCur, 0o700)
	_ = os.WriteFile(filepath.Join(claudeDir, "config.json"), []byte(`{"schema_version":12}`), 0o600)
	if err := os.Symlink(filepath.Join(claudeDir, "config.json"), filepath.Join(cfgLeafCur, "config.json")); err != nil {
		t.Fatal(err)
	}
	_, _, runErr = Run(context.Background(), Options{
		CuratorHome:      cfgLeafCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + home},
	})
	if !errors.As(runErr, &preErr) || preErr.Code != "protected_root" || preErr.ExitCode != 1 {
		t.Fatalf("expected user config.json symlink into ~/.claude rejected protected_root, got %v", runErr)
	}
	// 2. SystemConfigPath placed inside ~/.claude/sys.json -> exit 1 protected_root BEFORE B10!
	_, _, runErr = Run(context.Background(), Options{
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(claudeDir, "sys.json"),
		Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + home},
	})
	if !errors.As(runErr, &preErr) || preErr.Code != "protected_root" || preErr.ExitCode != 1 {
		t.Fatalf("expected SystemConfigPath inside ~/.claude rejected protected_root, got %v", runErr)
	}

	// P0-1: Muse cross-harness symlink regression (XDG_DATA_HOME/muse -> ~/.claude) MUST fail closed
	// with protected_root and ZERO execution!
	museXDG := filepath.Join(base, "muse-xdg")
	_ = os.MkdirAll(museXDG, 0o700)
	if err := os.Symlink(claudeDir, filepath.Join(museXDG, "muse")); err != nil {
		t.Fatal(err)
	}
	museMarker := filepath.Join(base, "muse-cross-ran")
	museBinDir := filepath.Join(base, "muse-clean-bin")
	_ = os.MkdirAll(museBinDir, 0o700)
	writeStubScript(t, museBinDir, "muse", fmt.Sprintf("#!/bin/sh\n: > %q\nexit 0\n", museMarker))
	repMuseCross, _, err := Run(context.Background(), Options{
		Harness:          "muse",
		Timeout:          5 * time.Second,
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=" + museBinDir + ":/usr/bin:/bin", "HOME=" + home, "XDG_DATA_HOME=" + museXDG},
	})
	if err != nil {
		t.Fatalf("Run muse cross-harness symlink: %v", err)
	}
	if r, ok := findProvider(repMuseCross, "muse"); !ok || r.Status != StatusError || r.ErrorCode != "protected_root" {
		t.Fatalf("expected muse with XDG_DATA_HOME/muse->~/.claude rejected protected_root, got %+v", repMuseCross.Providers)
	}
	if _, err := os.Stat(museMarker); !os.IsNotExist(err) {
		t.Fatalf("muse with XDG_DATA_HOME/muse symlinked to ~/.claude must never execute")
	}

	// P0-1b: Antigravity cross-harness symlink regression (GEMINI_CLI_HOME/.gemini -> ~/.claude)
	// MUST fail closed with protected_root and ZERO execution!
	agyGHome := filepath.Join(base, "agy-ghome")
	_ = os.MkdirAll(agyGHome, 0o700)
	if err := os.Symlink(claudeDir, filepath.Join(agyGHome, ".gemini")); err != nil {
		t.Fatal(err)
	}
	agyMarker := filepath.Join(base, "agy-cross-ran")
	agyBinDir := filepath.Join(base, "agy-clean-bin")
	_ = os.MkdirAll(agyBinDir, 0o700)
	writeStubScript(t, agyBinDir, "agy", fmt.Sprintf("#!/bin/sh\n: > %q\nexit 0\n", agyMarker))
	repAgyCross, _, err := Run(context.Background(), Options{
		Harness:          "antigravity",
		Timeout:          5 * time.Second,
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=" + agyBinDir + ":/usr/bin:/bin", "HOME=" + home, "GEMINI_CLI_HOME=" + agyGHome},
	})
	if err != nil {
		t.Fatalf("Run agy cross-harness symlink: %v", err)
	}
	if r, ok := findProvider(repAgyCross, "agy"); !ok || r.Status != StatusError || r.ErrorCode != "protected_root" {
		t.Fatalf("expected agy with GEMINI_CLI_HOME/.gemini->~/.claude rejected protected_root, got %+v", repAgyCross.Providers)
	}
	if _, err := os.Stat(agyMarker); !os.IsNotExist(err) {
		t.Fatalf("agy with GEMINI_CLI_HOME/.gemini symlinked to ~/.claude must never execute")
	}

	// P0-2: Unset TMPDIR in Options.Env when platform default os.TempDir() points inside ~/.claude
	// MUST fail closed BEFORE B10 and create ZERO scratch directories inside ~/.claude!
	t.Setenv("TMPDIR", claudeDir)
	beforeEntries, _ := os.ReadDir(claudeDir)
	_, _, runErr = Run(context.Background(), Options{
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + home}, // TMPDIR intentionally unset!
	})
	if !errors.As(runErr, &preErr) || preErr.Code != "protected_root" || preErr.ExitCode != 1 {
		t.Fatalf("expected unset TMPDIR falling back to protected os.TempDir() rejected protected_root, got %v", runErr)
	}
	afterEntries, _ := os.ReadDir(claudeDir)
	if len(afterEntries) != len(beforeEntries) {
		t.Fatalf("unset TMPDIR collision must not create any scratch directory inside ~/.claude")
	}

	// P0-3 (POSIX symlink+.. component-by-component resolution):
	// Given /t/jump -> /t/home/child, a Muse, Antigravity, or scratch symlink
	// targeting /t/jump/../.claude resolves physically to /t/home/.claude (NOT /t/.claude!).
	homeChild := filepath.Join(home, "child")
	_ = os.MkdirAll(homeChild, 0o700)
	jumpLink := filepath.Join(base, "jump")
	if err := os.Symlink(homeChild, jumpLink); err != nil {
		t.Fatal(err)
	}
	chainedTarget := jumpLink + "/../.claude"

	// Direct resolver check: both absolute and relative chained symlink+.. resolve to physical ~/.claude!
	physClaude, err := resolvePathPhysicalNoOpen(claudeDir)
	if err != nil {
		t.Fatalf("resolvePathPhysicalNoOpen(claudeDir): %v", err)
	}
	gotChained, err := resolvePathPhysicalNoOpen(chainedTarget)
	if err != nil || gotChained != physClaude {
		t.Fatalf("resolvePathPhysicalNoOpen(%q) = (%q, %v), want %q", chainedTarget, gotChained, err, physClaude)
	}
	relJump := filepath.Join(base, "rel-to-claude")
	if err := os.Symlink("jump/../.claude", relJump); err != nil {
		t.Fatal(err)
	}
	if gotRel, err := resolvePathPhysicalNoOpen(relJump); err != nil || gotRel != physClaude {
		t.Fatalf("resolvePathPhysicalNoOpen(%q) = (%q, %v), want %q", relJump, gotRel, err, physClaude)
	}

	// 1. Muse symlink XDG_DATA_HOME/muse -> /t/jump/../.claude -> protected_root, 0 exec!
	museChainedXDG := filepath.Join(base, "muse-chained-xdg")
	_ = os.MkdirAll(museChainedXDG, 0o700)
	if err := os.Symlink(chainedTarget, filepath.Join(museChainedXDG, "muse")); err != nil {
		t.Fatal(err)
	}
	museChainedMarker := filepath.Join(base, "muse-chained-ran")
	museChainedBin := filepath.Join(base, "muse-chained-bin")
	_ = os.MkdirAll(museChainedBin, 0o700)
	writeStubScript(t, museChainedBin, "muse", fmt.Sprintf("#!/bin/sh\n: > %q\nexit 0\n", museChainedMarker))
	repMuseChained, _, err := Run(context.Background(), Options{
		Harness:          "muse",
		Timeout:          5 * time.Second,
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=" + museChainedBin + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + base, "XDG_DATA_HOME=" + museChainedXDG},
	})
	if err != nil {
		t.Fatalf("Run muse chained symlink: %v", err)
	}
	if r, ok := findProvider(repMuseChained, "muse"); !ok || r.Status != StatusError || r.ErrorCode != "protected_root" {
		t.Fatalf("expected muse chained symlink->jump/../.claude rejected protected_root, got %+v", repMuseChained.Providers)
	}
	if _, err := os.Stat(museChainedMarker); !os.IsNotExist(err) {
		t.Fatalf("muse with chained symlink into ~/.claude must never execute")
	}

	// 2. Antigravity symlink GEMINI_CLI_HOME/.gemini -> /t/jump/../.claude -> protected_root, 0 exec!
	agyChainedHome := filepath.Join(base, "agy-chained-home")
	_ = os.MkdirAll(agyChainedHome, 0o700)
	if err := os.Symlink(chainedTarget, filepath.Join(agyChainedHome, ".gemini")); err != nil {
		t.Fatal(err)
	}
	agyChainedMarker := filepath.Join(base, "agy-chained-ran")
	agyChainedBin := filepath.Join(base, "agy-chained-bin")
	_ = os.MkdirAll(agyChainedBin, 0o700)
	writeStubScript(t, agyChainedBin, "agy", fmt.Sprintf("#!/bin/sh\n: > %q\nexit 0\n", agyChainedMarker))
	repAgyChained, _, err := Run(context.Background(), Options{
		Harness:          "antigravity",
		Timeout:          5 * time.Second,
		CuratorHome:      cleanCur,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=" + agyChainedBin + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + base, "GEMINI_CLI_HOME=" + agyChainedHome},
	})
	if err != nil {
		t.Fatalf("Run agy chained symlink: %v", err)
	}
	if r, ok := findProvider(repAgyChained, "agy"); !ok || r.Status != StatusError || r.ErrorCode != "protected_root" {
		t.Fatalf("expected agy chained symlink->jump/../.claude rejected protected_root, got %+v", repAgyChained.Providers)
	}
	if _, err := os.Stat(agyChainedMarker); !os.IsNotExist(err) {
		t.Fatalf("agy with chained symlink into ~/.claude must never execute")
	}

	// 3. Scratch symlink TMPDIR -> /t/jump/../.claude AND raw TMPDIR=/t/jump/../.claude ->
	// exit 1 protected_root BEFORE B10 with ZERO scratch directories created in ~/.claude!
	scratchChainedLink := filepath.Join(base, "scratch-chained-link")
	if err := os.Symlink(chainedTarget, scratchChainedLink); err != nil {
		t.Fatal(err)
	}
	for _, tmpVal := range []string{scratchChainedLink, chainedTarget} {
		beforeChained, _ := os.ReadDir(claudeDir)
		_, _, runErr = Run(context.Background(), Options{
			CuratorHome:      cleanCur,
			SystemConfigPath: filepath.Join(base, "absent-sys.json"),
			Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + tmpVal},
		})
		if !errors.As(runErr, &preErr) || preErr.Code != "protected_root" || preErr.ExitCode != 1 {
			t.Fatalf("expected chained TMPDIR=%q rejected protected_root, got %v", tmpVal, runErr)
		}
		afterChained, _ := os.ReadDir(claudeDir)
		if len(afterChained) != len(beforeChained) {
			t.Fatalf("chained TMPDIR=%q must not create any scratch directory inside ~/.claude", tmpVal)
		}
	}

	// P0-4 (B10 /tmp -> /private/tmp raw-vs-cleaned path divergence regression) + P2 initial queue bound:
	// Given HOME=/private/tmp/<r5>, /tmp/<r5>/jump -> /private/tmp/<r5>/safe/child,
	// --curator-home /tmp/<r5>/jump/../.claude: raw resolves to safe/.claude while
	// filepath.Clean resolves to /tmp/<r5>/.claude -> /private/tmp/<r5>/.claude (protected!).
	// MUST fail closed with protected_root BEFORE B10!
	tmpCase, err := os.MkdirTemp("/tmp", "curator-r5-b10-*")
	if err != nil {
		t.Fatalf("MkdirTemp /tmp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpCase) })
	_ = os.Chmod(tmpCase, 0o700)
	physTmpCase, err := resolvePathPhysicalNoOpen(tmpCase)
	if err != nil {
		t.Fatalf("resolvePathPhysicalNoOpen(tmpCase): %v", err)
	}
	r5Claude := filepath.Join(physTmpCase, ".claude")
	r5SafeChild := filepath.Join(physTmpCase, "safe", "child")
	_ = os.MkdirAll(r5Claude, 0o700)
	_ = os.MkdirAll(r5SafeChild, 0o700)
	_ = os.WriteFile(filepath.Join(r5Claude, "config.json"), []byte(`{"schema_version":12}`), 0o600)
	if err := os.Symlink(r5SafeChild, filepath.Join(tmpCase, "jump")); err != nil {
		t.Fatal(err)
	}
	_, _, runErr = Run(context.Background(), Options{
		CuratorHome:      tmpCase + "/jump/../.claude",
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + physTmpCase, "TMPDIR=" + base},
	})
	if !errors.As(runErr, &preErr) || preErr.Code != "protected_root" || preErr.ExitCode != 1 {
		t.Fatalf("expected macOS /tmp->/private/tmp raw-vs-cleaned --curator-home collision rejected protected_root, got %v", runErr)
	}

	// P2: initial component count > maxResolveQueueLen (4097 "./" segments) MUST fail closed!
	oversizedDotPath := "/" + strings.Repeat("./", maxResolveQueueLen+1) + "leaf"
	if _, err := resolvePathPhysicalNoOpen(oversizedDotPath); err == nil {
		t.Fatalf("expected >%d initial path components rejected", maxResolveQueueLen)
	}
}

func TestProxyNoProxyAndChildEnvIsolationMatrix(t *testing.T) {
	// Strict authority-only proxy URLs (P0-2).
	for _, okURL := range []string{"http://127.0.0.1:8080", "https://proxy.example.com:8443", "http://[::1]:3128/"} {
		if _, ok := SanitizeProxyURL(okURL); !ok {
			t.Fatalf("valid proxy URL rejected: %q", okURL)
		}
	}
	for _, badURL := range []string{
		"https://proxy.example?token=fixture123",
		"http://user:pass@127.0.0.1:8080",
		"https://proxy.example/secret-path",
		"https://proxy.example#frag",
		"socks5://127.0.0.1:1080",
		"http://127.0.0.1:99999",
		"http://proxy.example\nX: y",
	} {
		if _, ok := SanitizeProxyURL(badURL); ok {
			t.Fatalf("unsafe proxy URL accepted: %q", badURL)
		}
	}

	// Closed NO_PROXY grammar (P0-2).
	for _, okNP := range []string{"localhost,127.0.0.1,.example.com,10.0.0.0/8,::1,[::1]:8080,*"} {
		if _, ok := SanitizeNoProxy(okNP); !ok {
			t.Fatalf("valid NO_PROXY rejected: %q", okNP)
		}
	}
	for _, badNP := range []string{"token=fixture123", "user@host", "host?q=1", "bad host", "10.0.0.1/99"} {
		if _, ok := SanitizeNoProxy(badNP); ok {
			t.Fatalf("unsafe NO_PROXY accepted: %q", badNP)
		}
	}

	// Child env matrix across all 4 built-in readers + plugin base env.
	base := makePrivateTempDir(t)
	home := filepath.Join(base, "home")
	xdgRun := filepath.Join(base, "xdg-run")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(xdgRun, 0o700)

	callerEnv := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + home,
		"USER=synth-operator",
		"LOGNAME=synth-operator",
		"LANG=en_US.UTF-8",
		"OPENAI_API_KEY=sk-openai-secret-999999",
		"ANTHROPIC_API_KEY=sk-ant-secret-999999",
		"GEMINI_API_KEY=AIzaSyDummySecretValue00000000000000000",
		"CLAUDECODE=1",
		"CODEX_THREAD_ID=thread-123",
		"CODEX_MANAGED_PACKAGE_ROOT=" + filepath.Join(base, "npm"),
		"TBH_CREDENTIAL_BACKEND=file",
		"TASK_BOARD_CODEX_APP_SERVER_AUTH_TOKEN_ENV=LANG", // Indirect pointer naming LANG!
		"HTTP_PROXY=https://proxy.example?token=fixture123",
		"HTTPS_PROXY=http://127.0.0.1:8080",
		"NO_PROXY=token=fixture123",
		"XDG_RUNTIME_DIR=" + xdgRun,
		"XDG_CONFIG_HOME=" + filepath.Join(base, "xdg-cfg"),
		"BROWSER=/bin/evil-browser",
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE=false",
	}
	roots, err := BuildProtectedRoots(callerEnv, filepath.Join(base, "curator"))
	if err != nil {
		t.Fatal(err)
	}
	denied := ExtractDeniedPointerKeys(callerEnv)
	if !denied["LANG"] {
		t.Fatalf("expected indirect pointer target LANG in denied map")
	}

	hasKey := func(env []string, key string) (string, bool) {
		for _, e := range env {
			if k, v, ok := strings.Cut(e, "="); ok && k == key {
				return v, true
			}
		}
		return "", false
	}

	// Binary resolution env for Codex carries CODEX_MANAGED_PACKAGE_ROOT; child env MUST NOT!
	binEnvCodex := BuildBinaryResolutionEnv(codex.New(), callerEnv)
	if _, ok := hasKey(binEnvCodex, "CODEX_MANAGED_PACKAGE_ROOT"); !ok {
		t.Fatalf("expected CODEX_MANAGED_PACKAGE_ROOT in codex binary resolution env")
	}
	childCodex := BuildChildEnv(codex.New(), callerEnv, filepath.Join(home, ".codex"), roots, denied)
	for _, forbidden := range []string{"CODEX_MANAGED_PACKAGE_ROOT", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "CLAUDECODE", "CODEX_THREAD_ID", "LANG", "HTTP_PROXY", "NO_PROXY", "XDG_RUNTIME_DIR"} {
		if _, ok := hasKey(childCodex, forbidden); ok {
			t.Fatalf("codex child env leaked forbidden key %q", forbidden)
		}
	}
	if v, ok := hasKey(childCodex, "HTTPS_PROXY"); !ok || v != "http://127.0.0.1:8080" {
		t.Fatalf("expected clean HTTPS_PROXY preserved, got %q (%v)", v, ok)
	}
	if v, _ := hasKey(childCodex, "BROWSER"); v != "/usr/bin/false" {
		t.Fatalf("expected BROWSER=/usr/bin/false, got %q", v)
	}

	// Claude child env strips CLAUDECODE & cross-vendor keys.
	childClaude := BuildChildEnv(claude.New(), callerEnv, filepath.Join(home, ".claude"), roots, denied)
	for _, forbidden := range []string{"CLAUDECODE", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CODEX_HOME", "LANG"} {
		if _, ok := hasKey(childClaude, forbidden); ok {
			t.Fatalf("claude child env leaked %q", forbidden)
		}
	}

	// Agy child env forwards caller's AGY_CLI_FORCE_FILE_TOKEN_STORAGE verbatim
	// (omitted when unset so native Keychain auth works; forwarded when set),
	// disables auto-update, pins BROWSER=/usr/bin/false & NO_BROWSER=1, and uses exact XDG_RUNTIME_DIR.
	childAgy := BuildChildEnv(agy.New(), callerEnv, "", roots, denied)
	if v, ok := hasKey(childAgy, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"); !ok || v != "false" {
		t.Fatalf("expected caller AGY_CLI_FORCE_FILE_TOKEN_STORAGE=false forwarded verbatim, got %q (%v)", v, ok)
	}
	if v, _ := hasKey(childAgy, "AGY_CLI_DISABLE_AUTO_UPDATE"); v != "true" {
		t.Fatalf("expected AGY_CLI_DISABLE_AUTO_UPDATE=true, got %q", v)
	}
	if v, _ := hasKey(childAgy, "BROWSER"); v != "/usr/bin/false" {
		t.Fatalf("expected BROWSER=/usr/bin/false, got %q", v)
	}
	if v, _ := hasKey(childAgy, "NO_BROWSER"); v != "1" {
		t.Fatalf("expected NO_BROWSER=1, got %q", v)
	}
	wantXDG, err := resolvePathPhysicalNoOpen(xdgRun)
	if err != nil {
		t.Fatalf("resolvePathPhysicalNoOpen(xdgRun): %v", err)
	}
	if v, _ := hasKey(childAgy, "XDG_RUNTIME_DIR"); v != wantXDG {
		t.Fatalf("expected XDG_RUNTIME_DIR=%s, got %q", wantXDG, v)
	}
	var callerEnvAgyUnset []string
	for _, kv := range callerEnv {
		if !strings.HasPrefix(kv, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=") {
			callerEnvAgyUnset = append(callerEnvAgyUnset, kv)
		}
	}
	childAgyUnset := BuildChildEnv(agy.New(), callerEnvAgyUnset, "", roots, denied)
	if v, ok := hasKey(childAgyUnset, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"); ok {
		t.Fatalf("expected unset AGY_CLI_FORCE_FILE_TOKEN_STORAGE omitted from agy quota env, got %q", v)
	}
	childAgyTrue := BuildChildEnv(agy.New(), append(append([]string(nil), callerEnvAgyUnset...), "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true"), "", roots, denied)
	if v, ok := hasKey(childAgyTrue, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"); !ok || v != "true" {
		t.Fatalf("expected AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true forwarded to agy quota env, got %q (%v)", v, ok)
	}

	// Muse child env excludes ambient TBH_CREDENTIAL_BACKEND and pins MUSE_NO_AUTO_UPDATE=1.
	childMuse := BuildChildEnv(muse.New(), callerEnv, "", roots, denied)
	if _, ok := hasKey(childMuse, "TBH_CREDENTIAL_BACKEND"); ok {
		t.Fatalf("muse child env must not inherit ambient TBH_CREDENTIAL_BACKEND")
	}
	if v, _ := hasKey(childMuse, "MUSE_NO_AUTO_UPDATE"); v != "1" {
		t.Fatalf("expected MUSE_NO_AUTO_UPDATE=1, got %q", v)
	}

	// Plugin usage base env subtracts both indirect pointers AND configured credential names
	// (with populated synthetic USER and LANG values!).
	plugBase := BuildPluginUsageBaseEnv(callerEnv, denied, map[string]bool{"USER": true})
	if _, ok := hasKey(plugBase, "LANG"); ok {
		t.Fatalf("plugin base env leaked indirect pointer target LANG")
	}
	if _, ok := hasKey(plugBase, "USER"); ok {
		t.Fatalf("plugin base env leaked configured credential key USER")
	}
	if v, _ := hasKey(plugBase, "LOGNAME"); v != "synth-operator" {
		t.Fatalf("expected unconfigured synthetic LOGNAME preserved, got %q", v)
	}
	if v, _ := hasKey(plugBase, "BROWSER"); v != "/usr/bin/false" {
		t.Fatalf("plugin base env missing BROWSER=/usr/bin/false")
	}

	// Independent end-to-end Run() verification of BOTH manifest and usage ops subtracting
	// configured LANG and LC_ALL (non-pointer baseline keys!) plus sibling plugin credentials.
	curEnvTest := filepath.Join(base, "cur-env-test")
	binEnvTest := filepath.Join(base, "bin-env-test")
	_ = os.MkdirAll(binEnvTest, 0o700)
	manifestEnvFile := filepath.Join(base, "manifest-env.txt")
	usageEnvFile := filepath.Join(base, "usage-env.txt")
	pEnvSpy, sEnvSpy := writeStubScript(t, binEnvTest, "env-spy", fmt.Sprintf(`#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf 'USER=%%s|LANG=%%s|LC_ALL=%%s|OWN_CRED=%%s|OTHER_CRED=%%s|BROWSER=%%s|NO_BROWSER=%%s\n' "$USER" "$LANG" "$LC_ALL" "$OWN_CRED" "$OTHER_CRED" "$BROWSER" "$NO_BROWSER" > %q
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"spy-v","display_name":"Spy","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"auth_env_vars":["OWN_CRED","LANG"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    printf 'USER=%%s|LANG=%%s|LC_ALL=%%s|OWN_CRED=%%s|OTHER_CRED=%%s|BROWSER=%%s|NO_BROWSER=%%s\n' "$USER" "$LANG" "$LC_ALL" "$OWN_CRED" "$OTHER_CRED" "$BROWSER" "$NO_BROWSER" > %q
    printf '{"protocol":"curator-vendor-plugin/v1","op":"usage","ok":true,"result":{"supported":true,"summary":"clean-ok","remaining_fraction":0.75}}\n'
    ;;
esac
`, manifestEnvFile, usageEnvFile))
	fTrue := true
	writeUserConfig(t, curEnvTest, map[string]any{
		"vendors": map[string]any{
			"spy-v":   map[string]any{"binary": pEnvSpy, "sha256": sEnvSpy, "allowed_auth_env": []string{"OWN_CRED", "LANG"}, "allow_usage_env": fTrue},
			"other-v": map[string]any{"binary": pEnvSpy, "sha256": sEnvSpy, "allowed_auth_env": []string{"LC_ALL", "OTHER_CRED"}},
		},
	})
	repSpy, _, err := Run(context.Background(), Options{
		Vendor:           "spy-v",
		Timeout:          15 * time.Second,
		CuratorHome:      curEnvTest,
		SystemConfigPath: filepath.Join(base, "absent-sys.json"),
		Env: []string{
			"PATH=" + binEnvTest + ":/usr/bin:/bin",
			"HOME=" + home,
			"USER=synth-operator",
			"LANG=en_US.UTF-8",
			"LC_ALL=C.UTF-8",
			"OWN_CRED=OwnSecretToken9999",
			"OTHER_CRED=SiblingSecretToken9999",
		},
		Now: func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil || len(repSpy.Providers) != 1 || repSpy.Providers[0].Status != StatusOK {
		t.Fatalf("spy-v Run failed: err=%v rep=%+v", err, repSpy)
	}
	mEnv, err := os.ReadFile(manifestEnvFile)
	if err != nil {
		t.Fatalf("read manifest env capture: %v", err)
	}
	if strings.TrimSpace(string(mEnv)) != "USER=synth-operator|LANG=|LC_ALL=|OWN_CRED=|OTHER_CRED=|BROWSER=/usr/bin/false|NO_BROWSER=1" {
		t.Fatalf("manifest op leaked configured LANG/LC_ALL/creds: %q", string(mEnv))
	}
	uEnv, err := os.ReadFile(usageEnvFile)
	if err != nil {
		t.Fatalf("read usage env capture: %v", err)
	}
	if strings.TrimSpace(string(uEnv)) != "USER=synth-operator|LANG=|LC_ALL=|OWN_CRED=OwnSecretToken9999|OTHER_CRED=|BROWSER=/usr/bin/false|NO_BROWSER=1" {
		t.Fatalf("usage op env mismatch (must subtract configured LANG/LC_ALL/OTHER_CRED and pass ONLY OWN_CRED): %q", string(uEnv))
	}
}

// --- 2. Agy Qualification Preflight: Floor 1.5.16, Major Cutover < 2.0.0, Exact Flags, Inode Continuity (P0-4, P1-1, P1-2) ---

func TestAgyQualificationPreflightFloorCutoverFlagsAndInodeSwap(t *testing.T) {
	base := makePrivateTempDir(t)
	home := filepath.Join(base, "home")
	curHome := filepath.Join(base, "curator")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(curHome, 0o700)
	absSys := filepath.Join(base, "absent-sys.json")

	cases := []struct {
		name           string
		version        string
		help           string
		helpOnStderr   bool
		wantStatus     string
		wantCode       string
		expectQuotaRun bool
	}{
		{
			name:           "below_verified_floor_1_5_15",
			version:        "1.5.15",
			help:           "--output-format --mode --print-timeout --print=<prompt>",
			wantStatus:     StatusUnsupported,
			wantCode:       "version_unsupported",
			expectQuotaRun: false,
		},
		{
			name:           "major_cutover_2_0_0_refused",
			version:        "2.0.0",
			help:           "--output-format --mode --print-timeout --print=<prompt>",
			wantStatus:     StatusUnsupported,
			wantCode:       "version_unsupported",
			expectQuotaRun: false,
		},
		{
			name:           "missing_required_flag_and_substring_trap",
			version:        "1.5.21",
			help:           "--output-format --mode-extra --print-timeout --print=<p>",
			wantStatus:     StatusUnsupported,
			wantCode:       "capability_unsupported",
			expectQuotaRun: false,
		},
		{
			name:           "print_timeout_alone_never_satisfies_print_flag",
			version:        "1.6.4",
			help:           "Usage of agy:\n  --mode           Execution mode\n  --output-format  Output format\n  --print-timeout  Timeout for print mode\n",
			wantStatus:     StatusUnsupported,
			wantCode:       "capability_unsupported",
			expectQuotaRun: false,
		},
		{
			name:           "qualified_1_5_21_succeeds",
			version:        "1.5.21",
			help:           "Usage: agy --output-format json --mode plan --print-timeout 2m --print=<cmd>",
			wantStatus:     StatusOK,
			wantCode:       "",
			expectQuotaRun: true,
		},
		{
			name:           "qualified_1_6_4_go_flag_style_bare_print_succeeds",
			version:        "1.6.4",
			help:           "Usage of agy:\n  --mode           Set the agent execution mode\n  --output-format  Output format for print mode\n  -p               Short alias for --print\n  --print          Run a single prompt non-interactively\n  --print-timeout  Optional time limit for print mode\n",
			wantStatus:     StatusOK,
			wantCode:       "",
			expectQuotaRun: true,
		},
		{
			name:           "qualified_1_6_4_go_flag_usage_on_stderr_succeeds",
			version:        "1.6.4",
			help:           "Usage of agy:\n  --mode           Set the agent execution mode\n  --output-format  Output format for print mode\n  -p               Short alias for --print\n  --print          Run a single prompt non-interactively\n  --print-timeout  Optional time limit for print mode\n",
			helpOnStderr:   true,
			wantStatus:     StatusOK,
			wantCode:       "",
			expectQuotaRun: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := filepath.Join(base, "bin-"+tc.name)
			_ = os.MkdirAll(binDir, 0o700)
			quotaMarker := filepath.Join(base, "quota-ran-"+tc.name)
			quotaForceEnv := filepath.Join(base, "quota-force-env-"+tc.name)
			helpRedir := ""
			if tc.helpOnStderr {
				helpRedir = " >&2"
			}
			script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then
  if [ "$AGY_CLI_FORCE_FILE_TOKEN_STORAGE" != "true" ] || [ "$AGY_CLI_DISABLE_AUTO_UPDATE" != "true" ] || [ "$BROWSER" != "/usr/bin/false" ] || [ "$NO_BROWSER" != "1" ]; then exit 42; fi
  echo "%s"
  exit 0
fi
if [ "$1" = "--help" ]; then
  if [ "$AGY_CLI_FORCE_FILE_TOKEN_STORAGE" != "true" ] || [ "$AGY_CLI_DISABLE_AUTO_UPDATE" != "true" ] || [ "$BROWSER" != "/usr/bin/false" ] || [ "$NO_BROWSER" != "1" ]; then exit 43; fi
  echo "%s"%s
  exit 0
fi
if [ "$AGY_CLI_DISABLE_AUTO_UPDATE" != "true" ] || [ "$BROWSER" != "/usr/bin/false" ] || [ "$NO_BROWSER" != "1" ]; then exit 44; fi
if [ "${AGY_CLI_FORCE_FILE_TOKEN_STORAGE+set}" = "set" ]; then
  printf '%%s' "$AGY_CLI_FORCE_FILE_TOKEN_STORAGE" > %q
else
  printf '<unset>' > %q
fi
touch %q
echo '{"status":"SUCCESS","num_turns":0,"command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","description":"desc","buckets":[{"id":"g1","name":"Gemini Pro","window":"weekly","remaining_fraction":0.75,"reset_time":"2026-12-30T00:00:00Z"}]}]}}}'
`, tc.version, tc.help, helpRedir, quotaForceEnv, quotaForceEnv, quotaMarker)
			writeStubScript(t, binDir, "agy", script)

			rep, _, err := Run(context.Background(), Options{
				Harness:          "antigravity",
				Timeout:          15 * time.Second,
				CuratorHome:      curHome,
				SystemConfigPath: absSys,
				Env:              []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + home},
				Now:              func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) },
			})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			row, ok := findProvider(rep, "agy")
			if !ok {
				t.Fatalf("missing agy row in %+v", rep.Providers)
			}
			if row.Status != tc.wantStatus || row.ErrorCode != tc.wantCode {
				t.Fatalf("got status=%s code=%s, want status=%s code=%s", row.Status, row.ErrorCode, tc.wantStatus, tc.wantCode)
			}
			_, markerErr := os.Stat(quotaMarker)
			ran := markerErr == nil
			if ran != tc.expectQuotaRun {
				t.Fatalf("quota executed=%v, want %v", ran, tc.expectQuotaRun)
			}
			if tc.expectQuotaRun {
				gotForce, rerr := os.ReadFile(quotaForceEnv)
				if rerr != nil {
					t.Fatalf("read quota force env: %v", rerr)
				}
				if string(gotForce) != "<unset>" {
					t.Fatalf("when caller omits AGY_CLI_FORCE_FILE_TOKEN_STORAGE, quota exec must observe <unset>, got %q", string(gotForce))
				}
			}
		})
	}

	// Explicit caller AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true MUST be forwarded to BOTH preflight and quota exec.
	t.Run("caller_file_token_storage_true_forwarded_to_preflight_and_quota", func(t *testing.T) {
		binDir := filepath.Join(base, "bin-force-true")
		_ = os.MkdirAll(binDir, 0o700)
		quotaForceEnv := filepath.Join(base, "quota-force-true.txt")
		script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then
  if [ "$AGY_CLI_FORCE_FILE_TOKEN_STORAGE" != "true" ] || [ "$AGY_CLI_DISABLE_AUTO_UPDATE" != "true" ] || [ "$BROWSER" != "/usr/bin/false" ] || [ "$NO_BROWSER" != "1" ]; then exit 42; fi
  echo "1.6.4"
  exit 0
fi
if [ "$1" = "--help" ]; then
  if [ "$AGY_CLI_FORCE_FILE_TOKEN_STORAGE" != "true" ] || [ "$AGY_CLI_DISABLE_AUTO_UPDATE" != "true" ] || [ "$BROWSER" != "/usr/bin/false" ] || [ "$NO_BROWSER" != "1" ]; then exit 43; fi
  echo "Usage of agy: --mode --output-format --print --print-timeout" >&2
  exit 0
fi
if [ "$AGY_CLI_DISABLE_AUTO_UPDATE" != "true" ] || [ "$BROWSER" != "/usr/bin/false" ] || [ "$NO_BROWSER" != "1" ]; then exit 44; fi
printf '%%s' "${AGY_CLI_FORCE_FILE_TOKEN_STORAGE-<unset>}" > %q
echo '{"status":"SUCCESS","num_turns":0,"command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","description":"desc","buckets":[{"id":"g1","name":"Gemini Pro","window":"weekly","remaining_fraction":0.85,"reset_time":"2026-12-30T00:00:00Z"}]}]}}}'
`, quotaForceEnv)
		writeStubScript(t, binDir, "agy", script)

		rep, _, err := Run(context.Background(), Options{
			Harness:          "antigravity",
			Timeout:          15 * time.Second,
			CuratorHome:      curHome,
			SystemConfigPath: absSys,
			Env: []string{
				"PATH=" + binDir + ":/usr/bin:/bin",
				"HOME=" + home,
				"AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true",
			},
			Now: func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatalf("Run force=true: %v", err)
		}
		row, ok := findProvider(rep, "agy")
		if !ok || row.Status != StatusOK {
			t.Fatalf("expected StatusOK for caller force=true, got %+v", row)
		}
		gotForce, rerr := os.ReadFile(quotaForceEnv)
		if rerr != nil {
			t.Fatalf("read quota force env: %v", rerr)
		}
		if string(gotForce) != "true" {
			t.Fatalf("expected AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true forwarded to quota exec, got %q", string(gotForce))
		}
	})

	// Continuous (dev, ino) check: swapping agy binary inode between preflight and quota MUST fail closed!
	binDir := filepath.Join(base, "bin-swap")
	_ = os.MkdirAll(binDir, 0o700)
	quotaMarker := filepath.Join(base, "quota-ran-swap")
	goodScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.21"; exit 0; fi
if [ "$1" = "--help" ]; then echo "--output-format --mode --print-timeout --print=<p>"; exit 0; fi
touch %q
echo '{"status":"SUCCESS","num_turns":0,"command":{"name":"usage","data":{"groups":[]}}}'
`, quotaMarker)
	writeStubScript(t, binDir, "agy", goodScript)

	rep, _, err := Run(context.Background(), Options{
		Harness:          "antigravity",
		Timeout:          5 * time.Second,
		CuratorHome:      curHome,
		SystemConfigPath: absSys,
		Env:              []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + home},
		execHooks: execHooks{
			afterAgyPreflight: func(phys string) {
				// Replace file with a brand-new inode at the exact same pathname!
				tmpNew := phys + ".new"
				_ = os.WriteFile(tmpNew, []byte(goodScript), 0o700)
				_ = os.Rename(tmpNew, phys)
			},
		},
	})
	if err != nil {
		t.Fatalf("Run swap: %v", err)
	}
	row, _ := findProvider(rep, "agy")
	if row.Status != StatusError || row.ErrorCode != "binary_evidence_invalid" {
		t.Fatalf("expected inode swap refused binary_evidence_invalid, got %+v", row)
	}
	if _, err := os.Stat(quotaMarker); !os.IsNotExist(err) {
		t.Fatalf("swapped agy binary must not execute quota")
	}

	// Continuous (dev, ino) check BETWEEN --version and --help: --help and quota MUST NOT execute!
	binDirMid := filepath.Join(base, "bin-swap-mid")
	_ = os.MkdirAll(binDirMid, 0o700)
	helpMarker := filepath.Join(base, "help-ran-swap")
	midScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.21"; exit 0; fi
touch %q
echo "--output-format --mode --print-timeout --print=<p>"
`, helpMarker)
	writeStubScript(t, binDirMid, "agy", midScript)
	repMid, _, err := Run(context.Background(), Options{
		Harness:          "antigravity",
		Timeout:          15 * time.Second,
		CuratorHome:      curHome,
		SystemConfigPath: absSys,
		Env:              []string{"PATH=" + binDirMid + ":/usr/bin:/bin", "HOME=" + home},
		execHooks: execHooks{
			afterAgyVersion: func(phys string) {
				tmpNew := phys + ".new"
				_ = os.WriteFile(tmpNew, []byte(midScript), 0o700)
				_ = os.Rename(tmpNew, phys)
			},
		},
	})
	if err != nil {
		t.Fatalf("Run mid-preflight swap: %v", err)
	}
	if r, _ := findProvider(repMid, "agy"); r.Status != StatusError || r.ErrorCode != "binary_evidence_invalid" {
		t.Fatalf("expected --version->--help inode swap refused binary_evidence_invalid, got %+v", r)
	}
	if _, err := os.Stat(helpMarker); !os.IsNotExist(err) {
		t.Fatalf("swapped agy binary must not execute --help")
	}

	// Continuous (dev, ino) check on non-agy built-in (claude): swap before exec MUST fail closed!
	binDirClaude := filepath.Join(base, "bin-swap-claude")
	_ = os.MkdirAll(binDirClaude, 0o700)
	claudeRan := filepath.Join(base, "claude-swap-ran")
	claudeScript := fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 0\n", claudeRan)
	writeStubScript(t, binDirClaude, "claude", claudeScript)
	repClaudeSwap, _, err := Run(context.Background(), Options{
		Harness:          "claude_code",
		Timeout:          15 * time.Second,
		CuratorHome:      curHome,
		SystemConfigPath: absSys,
		Env:              []string{"PATH=" + binDirClaude + ":/usr/bin:/bin", "HOME=" + home},
		execHooks: execHooks{
			beforeExecReverify: func(phys string) {
				tmpNew := phys + ".new"
				_ = os.WriteFile(tmpNew, []byte(claudeScript), 0o700)
				_ = os.Rename(tmpNew, phys)
			},
		},
	})
	if err != nil {
		t.Fatalf("Run claude swap: %v", err)
	}
	if r, _ := findProvider(repClaudeSwap, "claude"); r.Status != StatusError || r.ErrorCode != "binary_evidence_invalid" {
		t.Fatalf("expected claude pre-exec inode swap refused binary_evidence_invalid, got %+v", r)
	}
	if _, err := os.Stat(claudeRan); !os.IsNotExist(err) {
		t.Fatalf("swapped claude binary must not execute")
	}
}

// --- 3. All 4 Built-In Readers, Ordered JSON-RPC Handshake, Amplification Guard, PGID Cleanup & Overflow Precedence ---

func TestAllFourBuiltInReadersAndJSONRPCHandshakeNegatives(t *testing.T) {
	base := makePrivateTempDir(t)
	home := filepath.Join(base, "home")
	binDir := filepath.Join(base, "bin")
	curHome := filepath.Join(base, "curator")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(binDir, 0o700)
	_ = os.MkdirAll(curHome, 0o700)
	absSys := filepath.Join(base, "absent-sys.json")

	// Symlinked CODEX_HOME (exercises macOS /var -> /private/var + symlink alias canonicalization!)
	realCodex := filepath.Join(home, "real-codex-dir")
	_ = os.MkdirAll(realCodex, 0o700)
	linkCodex := filepath.Join(home, "link-codex")
	if err := os.Symlink(realCodex, linkCodex); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	// 1. Codex stub (verifies two-phase handshake, CODEX_HOME canonical greeting, over-quota 115%!)
	writeStubScript(t, binDir, "codex", `#!/bin/sh
IFS= read -r line1
printf '{"id":1,"result":{"codexHome":"%s","userAgent":"codex/0.179.0"}}\n' "$CODEX_HOME"
IFS= read -r line2
IFS= read -r line3
printf '{"id":2,"result":{"rateLimits":{"limitId":"codex","limitName":"Codex","planType":"pro","primary":{"usedPercent":115.0,"windowDurationMins":300,"resetsAt":1798500000},"secondary":{"usedPercent":25.0,"windowDurationMins":10080,"resetsAt":1798900000}}}}\n'
`)

	// 2. Claude stub (single-shot JSON with zero turns, also prints a secret to STDERR proving non-disclosure!)
	writeStubScript(t, binDir, "claude", `#!/bin/sh
echo "stderr-leak-test sk-ant-secretstderr1234567890" >&2
printf '{"num_turns":0,"duration_api_ms":0,"is_error":false,"result":"You are currently using your subscription to power your Claude Code usage\\nCurrent session: 40%% used - resets Dec 28 at 5:00pm (UTC)\\nCurrent week (all models): 20%% used - resets Jan 2 at 12:00am (UTC)\\n"}\n'
`)

	// 3. Agy stub (version 1.5.21 + required flags + exact-fraction buckets)
	writeStubScript(t, binDir, "agy", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.21"; exit 0; fi
if [ "$1" = "--help" ]; then echo "--output-format --mode --print-timeout --print=<cmd>"; exit 0; fi
printf '{"status":"SUCCESS","num_turns":0,"command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","description":"Gemini pool","buckets":[{"id":"g-pro","name":"Gemini Pro","window":"weekly","remaining_fraction":0.8,"reset_time":"2026-12-30T00:00:00Z"}]}]}}}'
`)

	// 4. Muse stub (two-phase JSON-RPC -> LastObserved -> stale:true!)
	writeStubScript(t, binDir, "muse", `#!/bin/sh
IFS= read -r line1
printf '{"id":1,"result":{"server":"muse"}}\n'
IFS= read -r line2
IFS= read -r line3
printf '{"id":2,"result":{"usage":{"tier":"plus","observedAtMs":1798459100000,"window":{"usedPercent":30,"windowDurationMins":300,"resetsAtMs":1798470000000},"weekly":{"usedPercent":10,"resetsAtMs":1798900000000}}}}\n'
`)

	rep, secretVars, err := Run(context.Background(), Options{
		Timeout:          10 * time.Second,
		CuratorHome:      curHome,
		SystemConfigPath: absSys,
		Env:              []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + home, "CODEX_HOME=" + linkCodex},
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Run all 4 built-ins: %v", err)
	}
	if rep.Partial || rep.Truncated || len(rep.Providers) != 4 {
		t.Fatalf("expected 4 ok non-partial rows, got partial=%v trunc=%v len=%d rows=%+v", rep.Partial, rep.Truncated, len(rep.Providers), rep.Providers)
	}
	// Verify discarded stderr secret NEVER appeared anywhere in JSON or table!
	rawJSON, _ := EncodeUsageJSONLine(&rep)
	if strings.Contains(string(rawJSON), "secretstderr") {
		t.Fatalf("stderr secret leaked into JSON output!")
	}
	var tbl bytes.Buffer
	if err := FormatTable(&tbl, rep, secretVars); err != nil {
		t.Fatalf("FormatTable: %v", err)
	}
	if strings.Contains(tbl.String(), "secretstderr") {
		t.Fatalf("stderr secret leaked into table output!")
	}

	// Check Codex over-quota (115% used -> remaining_pct MUST be nil!) + home_display ~-collapsed!
	codexRow, _ := findProvider(rep, "codex")
	if codexRow.Status != StatusOK || codexRow.HomeDisplay != "~/real-codex-dir" || codexRow.Stale {
		t.Fatalf("codex row unexpected: %+v", codexRow)
	}
	foundOver := false
	for _, w := range codexRow.Windows {
		if w.Kind == "primary" {
			foundOver = true
			if w.UsedPct == nil || *w.UsedPct != 115.0 || w.RemainingPct != nil {
				t.Fatalf("over-quota codex window invalid: %+v", w)
			}
		}
	}
	if !foundOver {
		t.Fatalf("missing codex primary window")
	}

	// Check Claude (unknown measurement time -> observed_at omitted, stale: false!)
	claudeRow, _ := findProvider(rep, "claude")
	if claudeRow.Status != StatusOK || claudeRow.ObservedAt != "" || claudeRow.Stale {
		t.Fatalf("claude row unexpected: %+v", claudeRow)
	}

	// Check Muse (LastObserved -> stale: true regardless of age!)
	museRow, _ := findProvider(rep, "muse")
	if museRow.Status != StatusOK || !museRow.Stale {
		t.Fatalf("muse LastObserved must always be stale=true, got %+v", museRow)
	}

	// Negative JSON-RPC & single-shot protocol vectors:
	negCases := []struct {
		name       string
		harness    string
		binName    string
		script     string
		wantStatus string
		wantCode   string
	}{
		{
			name:       "codex_id1_401_aborts_before_after_initialize",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"error\":{\"code\":401,\"message\":\"unauth\"}}\\n'\n",
			wantStatus: StatusUnauthenticated,
			wantCode:   "unauthenticated",
		},
		{
			name:       "codex_premature_id2_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":2,\"result\":{}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_duplicate_id1_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_malformed_dual_result_and_error",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{},\"error\":{\"code\":1}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_consecutive_id1_id2_before_after_init_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}}}\\n' \"$CODEX_HOME\"\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_split_batch_premature_id2_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n{\"id\":2,' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\nprintf '\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_result_and_null_error_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\nprintf '{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}},\"error\":null}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_duplicate_id2_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\nprintf '{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}}}\\n{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":20}}}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_unknown_id99_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":99,\"result\":{}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_malformed_error_string_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"error\":\"boom\"}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_malformed_error_missing_code_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"error\":{\"message\":\"no code\"}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_uppercase_error_Code_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"error\":{\"Code\":401}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_case_folded_duplicate_error_code_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"error\":{\"code\":123,\"Code\":401}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_case_folded_duplicate_top_keys_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{},\"Error\":{\"code\":401}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_unicode_long_s_case_fold_result_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\nprintf '%s\\n' '{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}},\"re\\u017fult\":null}'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_duplicate_id_and_null_id_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"id\":null,\"result\":{}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_duplicate_response_after_id1_abort_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"error\":{\"code\":401}}\\n{\"id\":1,\"error\":{\"code\":401}}\\n'\n",
			wantStatus: StatusError,
			wantCode:   "payload_invalid",
		},
		{
			name:       "codex_intervening_notifications_accepted",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"method\":\"init/progress\",\"params\":{}}\\n'\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\nprintf '{\"method\":\"query/progress\",\"params\":{}}\\n'\nprintf '{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}}}\\n'\n",
			wantStatus: StatusOK,
			wantCode:   "",
		},
		{
			name:       "codex_spontaneous_nonzero_with_pipe_holding_stderr_stays_exec_failed",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\n(sleep 30 >&2) &\nprintf '{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}}}\\n'\nexit 7\n",
			wantStatus: StatusUnavailable,
			wantCode:   "exec_failed",
		},
		{
			name:       "codex_premature_eof_exit0_immediate_response_missing",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nexit 0\n",
			wantStatus: StatusError,
			wantCode:   "response_missing",
		},
		{
			name:       "codex_premature_eof_hung_child_immediate_exec_failed",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nexec >&-\nsleep 30\n",
			wantStatus: StatusUnavailable,
			wantCode:   "exec_failed",
		},
		{
			name:       "codex_spontaneous_nonzero_after_id2_rejected",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\nprintf '{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}}}\\n'\nexit 7\n",
			wantStatus: StatusUnavailable,
			wantCode:   "exec_failed",
		},
		{
			name:       "codex_id2_401_then_nonzero_exit_stays_exec_failed",
			harness:    "codex_cli",
			binName:    "codex",
			script:     "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\nprintf '{\"id\":2,\"error\":{\"code\":401,\"message\":\"unauthorized\"}}\\n'\nexit 7\n",
			wantStatus: StatusUnavailable,
			wantCode:   "exec_failed",
		},
		{
			name:       "claude_slash_unsupported_survives_privacy_audit",
			harness:    "claude_code",
			binName:    "claude",
			script:     "#!/bin/sh\nprintf '{\"num_turns\":0,\"duration_api_ms\":0,\"is_error\":true,\"result\":\"Unknown command: /usage\"}\\n'\n",
			wantStatus: StatusUnsupported,
			wantCode:   "slash_unsupported",
		},
		{
			name:       "claude_nonzero_exit_with_valid_json_never_ok",
			harness:    "claude_code",
			binName:    "claude",
			script:     "#!/bin/sh\nprintf '{\"num_turns\":0,\"duration_api_ms\":0,\"is_error\":false,\"result\":\"You are currently using your subscription to power your Claude Code usage\\\\nCurrent session: 10%% used - resets Dec 28 at 5:00pm (UTC)\\\\nCurrent week (all models): 20%% used - resets Jan 2 at 12:00am (UTC)\\\\n\"}\\n'\nexit 1\n",
			wantStatus: StatusUnavailable,
			wantCode:   "exec_failed",
		},
		{
			name:       "claude_stdout_overflow_1mib",
			harness:    "claude_code",
			binName:    "claude",
			script:     "#!/bin/sh\nhead -c 1150000 /dev/zero\n",
			wantStatus: StatusError,
			wantCode:   "response_too_large",
		},
		{
			name:       "claude_stderr_flood_1mib",
			harness:    "claude_code",
			binName:    "claude",
			script:     "#!/bin/sh\nhead -c 1150000 /dev/zero >&2\n",
			wantStatus: StatusError,
			wantCode:   "stderr_overflow",
		},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			nbDir := filepath.Join(base, "neg-"+tc.name)
			_ = os.MkdirAll(nbDir, 0o700)
			writeStubScript(t, nbDir, tc.binName, tc.script)
			r, _, rerr := Run(context.Background(), Options{
				Harness:          tc.harness,
				Timeout:          15 * time.Second,
				CuratorHome:      curHome,
				SystemConfigPath: absSys,
				Env:              []string{"PATH=" + nbDir + ":/usr/bin:/bin", "HOME=" + home, "CODEX_HOME=" + linkCodex},
				Now:              func() time.Time { return now },
			})
			if rerr != nil {
				t.Fatalf("Run %s: %v", tc.name, rerr)
			}
			if len(r.Providers) != 1 || r.Providers[0].Status != tc.wantStatus || r.Providers[0].ErrorCode != tc.wantCode {
				t.Fatalf("%s: got %+v, want %s/%s", tc.name, r.Providers, tc.wantStatus, tc.wantCode)
			}
		})
	}

	// Two-write premature id=2 BEFORE AfterInitialize (beforeAfterInitWrite delays write
	// long enough for child's second write to arrive in outR before AfterInitialize) -> payload_invalid!
	t.Run("codex_two_write_premature_id2_before_after_init_rejected", func(t *testing.T) {
		nbDir := filepath.Join(base, "neg-two-write-id2")
		_ = os.MkdirAll(nbDir, 0o700)
		writeStubScript(t, nbDir, "codex", "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nprintf '{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}}}\\n'\n")
		r, _, rerr := Run(context.Background(), Options{
			Harness:          "codex_cli",
			Timeout:          15 * time.Second,
			CuratorHome:      curHome,
			SystemConfigPath: absSys,
			Env:              []string{"PATH=" + nbDir + ":/usr/bin:/bin", "HOME=" + home, "CODEX_HOME=" + linkCodex},
			Now:              func() time.Time { return now },
			execHooks: execHooks{
				beforeAfterInitWrite: func() { time.Sleep(50 * time.Millisecond) },
			},
		})
		if rerr != nil || len(r.Providers) != 1 || r.Providers[0].Status != StatusError || r.Providers[0].ErrorCode != "payload_invalid" {
			t.Fatalf("two-write premature id=2 expected payload_invalid, got err=%v rep=%+v", rerr, r.Providers)
		}
	})

	// P1-1 deterministic writer barrier: child emits id=1, sleeps 20ms, then emits premature id=2
	// WITHOUT reading stdin; onBeforeAfterInitKernelWrite delays INSIDE stdinWriter AFTER supervisor's
	// initial poll and BEFORE kernel stdinW.Write -> pre-write poll catches premature id=2 under rpcWaitInit!
	t.Run("codex_premature_id2_between_poll_and_kernel_write_rejected", func(t *testing.T) {
		nbDir := filepath.Join(base, "neg-between-poll-write")
		_ = os.MkdirAll(nbDir, 0o700)
		writeStubScript(t, nbDir, "codex", "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nsleep 0.03\nprintf '{\"id\":2,\"result\":{\"rateLimits\":{\"limitId\":\"codex\",\"primary\":{\"usedPercent\":10}}}}\\n'\n")
		r, _, rerr := Run(context.Background(), Options{
			Harness:          "codex_cli",
			Timeout:          15 * time.Second,
			CuratorHome:      curHome,
			SystemConfigPath: absSys,
			Env:              []string{"PATH=" + nbDir + ":/usr/bin:/bin", "HOME=" + home, "CODEX_HOME=" + linkCodex},
			Now:              func() time.Time { return now },
			execHooks: execHooks{
				onBeforeAfterInitKernelWrite: func() { time.Sleep(120 * time.Millisecond) },
			},
		})
		if rerr != nil || len(r.Providers) != 1 || r.Providers[0].Status != StatusError || r.Providers[0].ErrorCode != "payload_invalid" {
			t.Fatalf("premature id=2 between poll and kernel write expected payload_invalid, got err=%v rep=%+v", rerr, r.Providers)
		}
	})

	// P0-3 deterministic waitCh-before-lineEvtCh synchronization: delayLineEvtEmit blocks id=1
	// delivery until onWaitChReceived proves waitCh ALREADY ran and closed stdinReqCh -> ZERO panic, exact response_missing!
	t.Run("codex_waitch_before_lineevt_deterministic_no_panic", func(t *testing.T) {
		nbDir := filepath.Join(base, "neg-waitch-det")
		_ = os.MkdirAll(nbDir, 0o700)
		writeStubScript(t, nbDir, "codex", "#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%s\"}}\\n' \"$CODEX_HOME\"\nexit 0\n")
		waitObserved := make(chan struct{})
		var closeOnce sync.Once
		r, _, rerr := Run(context.Background(), Options{
			Harness:          "codex_cli",
			Timeout:          15 * time.Second,
			CuratorHome:      curHome,
			SystemConfigPath: absSys,
			Env:              []string{"PATH=" + nbDir + ":/usr/bin:/bin", "HOME=" + home, "CODEX_HOME=" + linkCodex},
			Now:              func() time.Time { return now },
			execHooks: execHooks{
				delayLineEvtEmit: waitObserved,
				onWaitChReceived: func() { closeOnce.Do(func() { close(waitObserved) }) },
			},
		})
		if rerr != nil || len(r.Providers) != 1 || r.Providers[0].Status != StatusError || r.Providers[0].ErrorCode != "response_missing" {
			t.Fatalf("deterministic waitCh-before-lineEvtCh expected error/response_missing (no panic), got err=%v rep=%+v", rerr, r.Providers)
		}
	})

	// P1-2 exact near-deadline premature EOF classification (<100ms remaining before aggregate deadline):
	// clean exit 0 -> EXACT error/response_missing; nonzero exit 7 -> EXACT unavailable/exec_failed!
	t.Run("codex_premature_eof_near_deadline_exact_outcomes", func(t *testing.T) {
		for _, tc := range []struct {
			sub        string
			exitCode   int
			wantStatus string
			wantCode   string
		}{
			{"exit0", 0, StatusError, "response_missing"},
			{"exit7", 7, StatusUnavailable, "exec_failed"},
		} {
			t.Run(tc.sub, func(t *testing.T) {
				nbDir := filepath.Join(base, "neg-eof-near-dl-"+tc.sub)
				_ = os.MkdirAll(nbDir, 0o700)
				writeStubScript(t, nbDir, "codex", fmt.Sprintf("#!/bin/sh\nIFS= read -r l1\nprintf '{\"id\":1,\"result\":{\"codexHome\":\"%%s\"}}\\n' \"$CODEX_HOME\"\nIFS= read -r l2\nIFS= read -r l3\nexec >&-\nexit %d\n", tc.exitCode))
				const budget = 4 * time.Second
				start := time.Now()
				r, _, rerr := Run(context.Background(), Options{
					Harness:          "codex_cli",
					Timeout:          budget,
					CuratorHome:      curHome,
					SystemConfigPath: absSys,
					Env:              []string{"PATH=" + nbDir + ":/usr/bin:/bin", "HOME=" + home, "CODEX_HOME=" + linkCodex},
					Now:              func() time.Time { return now },
					execHooks: execHooks{
						beforeAfterInitWrite: func() {
							if rem := budget - time.Since(start) - 50*time.Millisecond; rem > 0 {
								time.Sleep(rem)
							}
						},
					},
				})
				if rerr != nil || len(r.Providers) != 1 || r.Providers[0].Status != tc.wantStatus || r.Providers[0].ErrorCode != tc.wantCode {
					t.Fatalf("near-deadline premature EOF (%s) got err=%v rep=%+v, want %s/%s", tc.sub, rerr, r.Providers, tc.wantStatus, tc.wantCode)
				}
			})
		}
	})

	// Pre-parse structural JSON boundary matrix (depth, string bytes, array items,
	// cumulative JSONL tokens, JSONL non-object lines, and full 64-bucket 900 KiB amplification payload!).
	buckets := make([]map[string]any, 64)
	for i := 0; i < 64; i++ {
		buckets[i] = map[string]any{"id": fmt.Sprintf("b%02d", i), "remaining_fraction": 0.5}
	}
	ampObj := map[string]any{
		"status":    "SUCCESS",
		"num_turns": 0,
		"command": map[string]any{
			"name": "usage",
			"data": map[string]any{
				"groups": []any{
					map[string]any{
						"name":        "G",
						"description": strings.Repeat("d", 900*1024),
						"buckets":     buckets,
					},
				},
			},
		},
	}
	ampPayload, _ := json.Marshal(ampObj)
	if err := checkBoundedQuotaJSON(ampPayload, false); err == nil {
		t.Fatalf("expected 900 KiB 64-bucket amplification payload rejected by checkBoundedQuotaJSON")
	}
	// Exact depth boundary: 32 passes, 33 fails.
	depth32 := []byte(strings.Repeat("[", 32) + strings.Repeat("]", 32))
	depth33 := []byte(strings.Repeat("[", 33) + strings.Repeat("]", 33))
	if err := checkBoundedQuotaJSON(depth32, false); err != nil {
		t.Fatalf("depth 32 should pass, got %v", err)
	}
	if err := checkBoundedQuotaJSON(depth33, false); err == nil {
		t.Fatalf("depth 33 should fail")
	}
	// Exact string byte boundary: 4096 passes, 4097 fails.
	str4096 := []byte(`{"s":"` + strings.Repeat("a", 4096) + `"}`)
	str4097 := []byte(`{"s":"` + strings.Repeat("a", 4097) + `"}`)
	if err := checkBoundedQuotaJSON(str4096, false); err != nil {
		t.Fatalf("string 4096 should pass, got %v", err)
	}
	if err := checkBoundedQuotaJSON(str4097, false); err == nil {
		t.Fatalf("string 4097 should fail")
	}
	// Exact array item boundary: 256 passes, 257 fails.
	arr256 := []byte("[" + strings.TrimSuffix(strings.Repeat("1,", 256), ",") + "]")
	arr257 := []byte("[" + strings.TrimSuffix(strings.Repeat("1,", 257), ",") + "]")
	if err := checkBoundedQuotaJSON(arr256, false); err != nil {
		t.Fatalf("array 256 should pass, got %v", err)
	}
	if err := checkBoundedQuotaJSON(arr257, false); err == nil {
		t.Fatalf("array 257 should fail")
	}
	// Cumulative JSONL token budget across lines AND non-object JSONL lines (arrays, strings, deep nesting)!
	oneLine := `{"a":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}` + "\n" // 21 tokens per line
	if err := checkBoundedQuotaJSON([]byte(strings.Repeat(oneLine, 3200)), true); err == nil {
		t.Fatalf("cumulative JSONL >65536 tokens across lines should fail")
	}
	if err := checkBoundedQuotaJSON(append(arr257, '\n'), true); err == nil {
		t.Fatalf("JSONL 257-element top-level array line must fail")
	}
	if err := checkBoundedQuotaJSON([]byte(`"`+strings.Repeat("z", 4097)+"\"\n"), true); err == nil {
		t.Fatalf("JSONL 4097-byte top-level string line must fail")
	}
	if err := checkBoundedQuotaJSON(append(depth33, '\n'), true); err == nil {
		t.Fatalf("JSONL depth-33 top-level array line must fail")
	}
}

func TestPGIDTeardownKillsPipeFreeAndPipeHoldingDescendantsAndPreStartCancel(t *testing.T) {
	base := makePrivateTempDir(t)
	home := filepath.Join(base, "home")
	binDir := filepath.Join(base, "bin")
	curHome := filepath.Join(base, "curator")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(binDir, 0o700)
	_ = os.MkdirAll(curHome, 0o700)
	absSys := filepath.Join(base, "absent-sys.json")
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	assertPIDDead := func(label, pidPath string) {
		t.Helper()
		rawPID, rerr := os.ReadFile(pidPath)
		if rerr != nil {
			t.Fatalf("%s: expected PID marker %s to exist: %v", label, pidPath, rerr)
		}
		var pid int
		if n, serr := fmt.Sscanf(strings.TrimSpace(string(rawPID)), "%d", &pid); serr != nil || n != 1 || pid <= 0 {
			t.Fatalf("%s: failed to parse PID from %q: %v", label, string(rawPID), serr)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("%s: grandchild pid %d survived unconditional -pgid teardown", label, pid)
	}

	// A. Pipe-free detached-stdio background grandchild in the same process group.
	pfPID := filepath.Join(base, "pipe-free.pid")
	writeStubScript(t, binDir, "claude", fmt.Sprintf(`#!/bin/sh
(sleep 30 </dev/null >/dev/null 2>&1) &
echo $! > %q
printf '{"num_turns":0,"duration_api_ms":0,"is_error":false,"result":"You are currently using your subscription to power your Claude Code usage\\nCurrent session: 10%%%% used - resets Dec 28 at 5:00pm (UTC)\\nCurrent week (all models): 20%%%% used - resets Jan 2 at 12:00am (UTC)\\n"}\n'
`, pfPID))
	rep, _, err := Run(context.Background(), Options{
		Harness:          "claude_code",
		Timeout:          15 * time.Second,
		CuratorHome:      curHome,
		SystemConfigPath: absSys,
		Env:              []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + home},
		Now:              func() time.Time { return now },
	})
	if err != nil || len(rep.Providers) != 1 || rep.Providers[0].Status != StatusOK {
		t.Fatalf("pipe-free teardown Run failed: err=%v rep=%+v", err, rep)
	}
	assertPIDDead("pipe_free_descendant", pfPID)

	// B. Pipe-holding background grandchild keeping stdout/stderr open after leader exits!
	phPID := filepath.Join(base, "pipe-hold.pid")
	writeStubScript(t, binDir, "claude", fmt.Sprintf(`#!/bin/sh
(sleep 30) &
echo $! > %q
printf '{"num_turns":0,"duration_api_ms":0,"is_error":false,"result":"You are currently using your subscription to power your Claude Code usage\\nCurrent session: 10%%%% used - resets Dec 28 at 5:00pm (UTC)\\nCurrent week (all models): 20%%%% used - resets Jan 2 at 12:00am (UTC)\\n"}\n'
`, phPID))
	repPH, _, err := Run(context.Background(), Options{
		Harness:          "claude_code",
		Timeout:          15 * time.Second,
		CuratorHome:      curHome,
		SystemConfigPath: absSys,
		Env:              []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + home},
		Now:              func() time.Time { return now },
	})
	if err != nil || len(repPH.Providers) != 1 || repPH.Providers[0].Status != StatusOK {
		t.Fatalf("pipe-holding teardown Run failed: err=%v rep=%+v", err, repPH)
	}
	assertPIDDead("pipe_holding_descendant", phPID)

	// C. Deterministic incomplete teardown barrier (holdTeardownDrain blocks stdoutDoneCh past
	// teardownGraceOverride -> 100% deterministic teardownIncomplete == true -> exec_failed, NEVER ok!).
	writeStubScript(t, binDir, "codex", `#!/bin/sh
IFS= read -r l1
printf '{"id":1,"result":{"codexHome":"%s"}}\n' "$CODEX_HOME"
IFS= read -r l2
IFS= read -r l3
printf '{"id":2,"result":{"rateLimits":{"limitId":"codex","primary":{"usedPercent":10}}}}\n'
`)
	codexHome := filepath.Join(home, ".codex")
	_ = os.MkdirAll(codexHome, 0o700)
	holdCh := make(chan struct{})
	defer close(holdCh)
	repInc, _, err := Run(context.Background(), Options{
		Harness:          "codex_cli",
		Timeout:          15 * time.Second,
		CuratorHome:      curHome,
		SystemConfigPath: absSys,
		Env:              []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + home, "CODEX_HOME=" + codexHome},
		Now:              func() time.Time { return now },
		execHooks: execHooks{
			teardownGraceOverride: 50 * time.Millisecond,
			holdTeardownDrain:     holdCh,
		},
	})
	if err != nil {
		t.Fatalf("Run incomplete teardown: %v", err)
	}
	if len(repInc.Providers) != 1 || repInc.Providers[0].Status == StatusOK || repInc.Providers[0].ErrorCode != "exec_failed" {
		t.Fatalf("expected deterministic incomplete teardown refused exec_failed (never ok), got %+v", repInc.Providers)
	}

	// D. Pre-start cancellation via instance-local hook (zero global state, race-safe!).
	ctx, cancel := context.WithCancel(context.Background())
	neverRan := filepath.Join(base, "never-ran")
	writeStubScript(t, binDir, "claude", fmt.Sprintf("#!/bin/sh\ntouch %q\n", neverRan))
	rep2, _, err := Run(ctx, Options{
		Harness:          "claude_code",
		Timeout:          5 * time.Second,
		CuratorHome:      curHome,
		SystemConfigPath: absSys,
		Env:              []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + home},
		execHooks: execHooks{
			beforeStart: func() { cancel() },
		},
	})
	if err != nil {
		t.Fatalf("Run pre-start cancel: %v", err)
	}
	if len(rep2.Providers) != 1 || rep2.Providers[0].ErrorCode != "probe_timeout" {
		t.Fatalf("expected probe_timeout on pre-start cancel, got %+v", rep2.Providers)
	}
	if _, err := os.Stat(neverRan); !os.IsNotExist(err) {
		t.Fatalf("cancelled pre-start process must not run")
	}
}

// --- 4. External Vendor Plugin Usage, 4-Quadrant Filters, Authorization Gate & Privacy Firewall ---

func TestFourQuadrantFiltersAndExternalVendorPluginUsageAndPrivacy(t *testing.T) {
	base := makePrivateTempDir(t)
	home := filepath.Join(base, "home")
	binDir := filepath.Join(base, "bin")
	curHome := filepath.Join(base, "curator")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(binDir, 0o700)
	_ = os.MkdirAll(curHome, 0o700)
	absSys := filepath.Join(base, "absent-sys.json")

	// Plugin 1: supports_usage=false (0 usage spawns!)
	noUsageMarker := filepath.Join(base, "no-usage-ran")
	pNoUsage, sNoUsage := writeStubScript(t, binDir, "plug-nousage", fmt.Sprintf(`#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"no-usage-v","display_name":"NoUsage","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":false}}\n'
    ;;
  *)
    touch %q
    exit 99
    ;;
esac
`, noUsageMarker))

	// Plugin 2: supports_usage=true, allow_usage_env=true, valid 0.0 fraction + offset reset_at -> UTC Z!
	// Append-only event log records exact manifest/usage counts for Q4 verification.
	zeroOpLog := filepath.Join(base, "zero-ops.log")
	pZero, sZero := writeStubScript(t, binDir, "plug-zero", fmt.Sprintf(`#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf 'manifest\n' >> %q
    if [ "$BROWSER" != "/usr/bin/false" ] || [ -n "$VENDOR_SECRET" ]; then exit 41; fi
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"zero-v","display_name":"ZeroV","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli","ext-h"],"auth_env_vars":["VENDOR_SECRET"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    printf 'usage\n' >> %q
    if [ "$BROWSER" != "/usr/bin/false" ] || [ "$VENDOR_SECRET" != "SuperOpaqueSecret99" ]; then exit 42; fi
    printf '{"protocol":"curator-vendor-plugin/v1","op":"usage","ok":true,"result":{"supported":true,"summary":"Pro tier exhausted","remaining_fraction":0.0,"reset_at":"2026-12-29T03:00:00+03:00"}}\n'
    ;;
esac
`, zeroOpLog, zeroOpLog))

	// Plugin 3: echoes forwarded secret wrapped in combining mark (abc\u0301123 -> MUST trigger privacy_violation!).
	// Payload written by Go's json.Marshal and emitted via POSIX `cat` (100% Dash/Ubuntu/macOS portable!).
	leakPayloadFile := filepath.Join(base, "leak-usage.json")
	leakJSON, _ := json.Marshal(map[string]any{
		"protocol": "curator-vendor-plugin/v1",
		"op":       "usage",
		"ok":       true,
		"result":   map[string]any{"supported": true, "summary": "plan abc\u0301123456789"},
	})
	_ = os.WriteFile(leakPayloadFile, append(leakJSON, '\n'), 0o600)
	pLeak, sLeak := writeStubScript(t, binDir, "plug-leak", fmt.Sprintf(`#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"sk-1234567890","display_name":"LeakV","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"auth_env_vars":["LEAK_SECRET"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    cat %q
    ;;
esac
`, leakPayloadFile))

	// Plugin 4: short secret (<8 bytes) -> summary withheld cleanly while numeric fraction survives!
	pShort, sShort := writeStubScript(t, binDir, "plug-short", `#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"short-v","display_name":"ShortV","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"auth_env_vars":["SHORT_TOK"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"usage","ok":true,"result":{"supported":true,"summary":"benign text","remaining_fraction":0.5}}\n'
    ;;
esac
`)

	// Plugin 5: returns supported:false WITH summary -> summary MUST be dropped, status=unsupported!
	pSupFalse, sSupFalse := writeStubScript(t, binDir, "plug-supfalse", `#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"supfalse-v","display_name":"SupFalse","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"usage","ok":true,"result":{"supported":false,"summary":"should be dropped"}}\n'
    ;;
esac
`)

	// Plugin 6: incompatible manifest compatible_harnesses -> rejected BEFORE usage spawn!
	incompatOpLog := filepath.Join(base, "incompat-ops.log")
	incompatUsageMarker := filepath.Join(base, "incompat-usage-ran")
	pIncompat, sIncompat := writeStubScript(t, binDir, "plug-incompat", fmt.Sprintf(`#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf 'manifest\n' >> %q
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"incompat-v","display_name":"Incompat","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["claude_code"],"auth_env_vars":["VENDOR_SECRET"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *)
    printf 'usage\n' >> %q
    : > %q
    exit 99
    ;;
esac
`, incompatOpLog, incompatOpLog, incompatUsageMarker))

	// Plugin 7: manifest returns wrong ID -> plugin_invalid_response with EXACTLY 1 manifest, 0 usage spawns!
	badIDOpLog := filepath.Join(base, "bad-id-ops.log")
	pBadID, sBadID := writeStubScript(t, binDir, "plug-badid", fmt.Sprintf(`#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf 'manifest\n' >> %q
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"wrong-vendor-id","display_name":"BadID","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli","ext-h","ext-h-all"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *)
    printf 'usage\n' >> %q
    exit 99
    ;;
esac
`, badIDOpLog, badIDOpLog))

	// Plugin 8: returns year-10000 UTC-overflow reset_at ("9999-12-31T23:30:00-01:00") -> per-row plugin_invalid_response without poisoning sibling rows!
	pBadTS, sBadTS := writeStubScript(t, binDir, "plug-badts", `#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"badts-v","display_name":"BadTS","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["ext-h"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"usage","ok":true,"result":{"supported":true,"summary":"overflow","remaining_fraction":0.5,"reset_at":"9999-12-31T23:30:00-01:00"}}\n'
    ;;
esac
`)

	// Plugin 9: static reciprocal-mismatch vendor (disallows ext-h while ext-h also disallows it) -> 0 exec!
	recipMarker := filepath.Join(base, "recip-ran")
	pRecip, sRecip := writeStubScript(t, binDir, "plug-recip", fmt.Sprintf("#!/bin/sh\n: > %q\nexit 99\n", recipMarker))

	// Plugin 10: harness-disallow zero-exec probe + disabled zero-exec probe!
	disallowedHMarker := filepath.Join(base, "disallowed-h-ran")
	pDisallowedH, sDisallowedH := writeStubScript(t, binDir, "plug-dish", fmt.Sprintf("#!/bin/sh\n: > %q\nexit 99\n", disallowedHMarker))
	disabledVMarker := filepath.Join(base, "disabled-v-ran")
	pDisabledV, sDisabledV := writeStubScript(t, binDir, "plug-disv", fmt.Sprintf("#!/bin/sh\n: > %q\nexit 99\n", disabledVMarker))

	// Plugin 11: failing plugin with short <8-byte secret alongside healthy sibling -> sibling summary MUST still be withheld!
	pShortFail, sShortFail := writeStubScript(t, binDir, "plug-short-fail", `#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"short-fail-v","display_name":"ShortFail","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["ext-h-sib"],"auth_env_vars":["SHORT_TOK"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    exit 1
    ;;
esac
`)
	pHealthySib, sHealthySib := writeStubScript(t, binDir, "plug-healthy-sib", `#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"healthy-sib-v","display_name":"HealthySib","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["ext-h-sib","ext-h-pre"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    printf '{"protocol":"curator-vendor-plugin/v1","op":"usage","ok":true,"result":{"supported":true,"summary":"healthy sibling text","remaining_fraction":0.9}}\n'
    ;;
esac
`)

	// Plugin 12: pre-start custody failure (mismatched SHA-256) with short secret alongside healthy sibling
	// -> failing plugin NEVER started, so healthy sibling summary MUST BE PRESERVED!
	pPreStartBad := filepath.Join(binDir, "plug-prestart-bad")
	_ = os.WriteFile(pPreStartBad, []byte("#!/bin/sh\nexit 0\n"), 0o700)
	badPin := strings.Repeat("a", 64)

	// External harness plugins (enabled & disabled).
	pHarness, sHarness := writeStubScript(t, binDir, "ext-h", "#!/bin/sh\nexit 0\n")

	fFalse := false
	fTrue := true
	writeUserConfig(t, curHome, map[string]any{
		"vendors": map[string]any{
			"no-usage-v":    map[string]any{"binary": pNoUsage, "sha256": sNoUsage},
			"zero-v":        map[string]any{"binary": pZero, "sha256": sZero, "allowed_auth_env": []string{"VENDOR_SECRET"}, "allow_usage_env": fTrue, "allowed_harnesses": []string{"codex_cli", "ext-h"}},
			"sk-1234567890": map[string]any{"binary": pLeak, "sha256": sLeak, "allowed_auth_env": []string{"LEAK_SECRET"}, "allow_usage_env": fTrue},
			"short-v":       map[string]any{"binary": pShort, "sha256": sShort, "allowed_auth_env": []string{"SHORT_TOK"}, "allow_usage_env": fTrue},
			"supfalse-v":    map[string]any{"binary": pSupFalse, "sha256": sSupFalse},
			"incompat-v":    map[string]any{"binary": pIncompat, "sha256": sIncompat, "allowed_auth_env": []string{"VENDOR_SECRET"}, "allow_usage_env": fTrue},
			"badid-v":       map[string]any{"binary": pBadID, "sha256": sBadID},
			"badts-v":       map[string]any{"binary": pBadTS, "sha256": sBadTS},
			"recip-v":       map[string]any{"binary": pRecip, "sha256": sRecip, "allowed_harnesses": []string{"claude_code"}},
			"dish-v":        map[string]any{"binary": pDisallowedH, "sha256": sDisallowedH},
			"disabled-v":    map[string]any{"binary": pDisabledV, "sha256": sDisabledV, "enabled": fFalse},
			"short-fail-v":  map[string]any{"binary": pShortFail, "sha256": sShortFail, "allowed_auth_env": []string{"SHORT_TOK"}, "allow_usage_env": fTrue},
			"prestart-v":    map[string]any{"binary": pPreStartBad, "sha256": badPin, "allowed_auth_env": []string{"SHORT_TOK"}, "allow_usage_env": fTrue},
			"healthy-sib-v": map[string]any{"binary": pHealthySib, "sha256": sHealthySib},
		},
		"harnesses": map[string]any{
			"ext-h":     map[string]any{"binary": pHarness, "sha256": sHarness, "allowed_vendors": []string{"zero-v", "openai", "badts-v"}},
			"ext-h-all": map[string]any{"binary": pHarness, "sha256": sHarness, "allowed_vendors": []string{"zero-v", "incompat-v", "badid-v"}},
			"ext-h-sib": map[string]any{"binary": pHarness, "sha256": sHarness, "allowed_vendors": []string{"short-fail-v", "healthy-sib-v"}},
			"ext-h-pre": map[string]any{"binary": pHarness, "sha256": sHarness, "allowed_vendors": []string{"prestart-v", "healthy-sib-v"}},
			"ext-dis-h": map[string]any{"binary": pHarness, "sha256": sHarness, "enabled": fFalse},
		},
		"bindings": map[string]any{
			"ext-h":     map[string]any{"default_vendor": "zero-v", "model_vendors": map[string]string{"m2": "incompat-v", "m3": "badts-v"}},
			"ext-h-sib": map[string]any{"default_vendor": "healthy-sib-v", "model_vendors": map[string]string{"m2": "short-fail-v"}},
			"ext-h-pre": map[string]any{"default_vendor": "healthy-sib-v", "model_vendors": map[string]string{"m2": "prestart-v"}},
			"kimi_code": map[string]any{"default_vendor": "zero-v"},
		},
	})

	env := []string{
		"PATH=" + binDir + ":/usr/bin:/bin",
		"HOME=" + home,
		"VENDOR_SECRET=SuperOpaqueSecret99",
		"LEAK_SECRET=abc123456789",
		"SHORT_TOK=abc12",
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	// A. Vendor-only: zero-v -> ok, remaining_pct=0, used_pct=100, UTC reset_at, authenticated="unknown".
	repZero, _, err := Run(context.Background(), Options{Vendor: "zero-v", Timeout: 15 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("zero-v: %v", err)
	}
	zr, _ := findProvider(repZero, "zero-v")
	if zr.Status != StatusOK || zr.Authenticated != AuthUnknown || len(zr.Windows) != 1 || *zr.Windows[0].RemainingPct != 0 || *zr.Windows[0].UsedPct != 100 || zr.Windows[0].ResetAt != "2026-12-29T00:00:00Z" {
		t.Fatalf("zero-v row mismatch: %+v", zr)
	}

	// B. Vendor-only: no-usage-v -> unsupported with ZERO usage spawns!
	repNU, _, err := Run(context.Background(), Options{Vendor: "no-usage-v", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repNU.Providers) != 1 || repNU.Providers[0].Status != StatusUnsupported || repNU.Providers[0].ErrorCode != pluginsdk.ErrUsageUnsupported {
		t.Fatalf("no-usage-v mismatch: err=%v rep=%+v", err, repNU)
	}
	if _, err := os.Stat(noUsageMarker); !os.IsNotExist(err) {
		t.Fatalf("supports_usage=false must never spawn usage op")
	}

	// C. Vendor-only: sk-1234567890 leaking combining-mark secret -> reconstructed cleanly as schema-valid privacy_violation!
	repLeak, _, err := Run(context.Background(), Options{Vendor: "sk-1234567890", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repLeak.Providers) != 1 || repLeak.Providers[0].Status != StatusError || repLeak.Providers[0].ErrorCode != "privacy_violation" || repLeak.Providers[0].ID != "sk-1234567890" {
		t.Fatalf("leak reconstruction mismatch: err=%v rep=%+v", err, repLeak)
	}

	// D. Short secret (<8 bytes) withholds summary while preserving valid 50% numeric window!
	repShort, _, err := Run(context.Background(), Options{Vendor: "short-v", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repShort.Providers) != 1 || repShort.Providers[0].Status != StatusOK || repShort.Providers[0].Summary != "" || len(repShort.Providers[0].Windows) != 1 {
		t.Fatalf("short secret withholding mismatch: err=%v rep=%+v", err, repShort)
	}

	// E. supported:false drops summary cleanly!
	repSF, _, err := Run(context.Background(), Options{Vendor: "supfalse-v", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repSF.Providers) != 1 || repSF.Providers[0].Status != StatusUnsupported || repSF.Providers[0].Summary != "" {
		t.Fatalf("supported:false projection mismatch: err=%v rep=%+v", err, repSF)
	}

	// F. Harness-only on ext-h: zero-v runs ok, incompat-v fails static reciprocal allowlist (incompatible_vendor) with ZERO spawns!
	repExtH, _, err := Run(context.Background(), Options{Harness: "ext-h", Timeout: 15 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("harness ext-h: %v", err)
	}
	if r, ok := findProvider(repExtH, "zero-v"); !ok || r.Status != StatusOK {
		t.Fatalf("ext-h missing ok zero-v: %+v", repExtH.Providers)
	}
	if r, ok := findProvider(repExtH, "incompat-v"); !ok || r.Status != StatusError || r.ErrorCode != pluginsdk.ErrIncompatibleVendor {
		t.Fatalf("ext-h expected incompatible_vendor for incompat-v, got %+v", repExtH.Providers)
	}
	// badts-v returns year-10000 UTC-overflow reset_at -> MUST fail per-row plugin_invalid_response while zero-v stays ok!
	if r, ok := findProvider(repExtH, "badts-v"); !ok || r.Status != StatusError || r.ErrorCode != pluginsdk.ErrPluginInvalidResponse {
		t.Fatalf("ext-h expected per-row plugin_invalid_response for badts-v without poisoning zero-v, got %+v", repExtH.Providers)
	}
	if _, err := os.Stat(incompatUsageMarker); !os.IsNotExist(err) {
		t.Fatalf("rejected harness-bound vendor must never spawn usage")
	}

	// G. Post-manifest compatible_harnesses mismatch (--vendor incompat-v --harness codex_cli) -> 0 usage spawns!
	repIncompatQ2, _, err := Run(context.Background(), Options{Vendor: "incompat-v", Harness: "codex_cli", Timeout: 15 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repIncompatQ2.Providers) != 1 || repIncompatQ2.Providers[0].ErrorCode != pluginsdk.ErrIncompatibleHarness {
		t.Fatalf("Q2 post-manifest mismatch expected incompatible_harness, got err=%v rep=%+v", err, repIncompatQ2)
	}
	if _, err := os.Stat(incompatUsageMarker); !os.IsNotExist(err) {
		t.Fatalf("post-manifest incompatible vendor must never spawn usage")
	}

	// H. Built-in model-only transport pair (--vendor alibaba --harness codex_cli) -> unsupported, NEVER probes OpenAI!
	repAlibabaCodex, _, err := Run(context.Background(), Options{Vendor: "alibaba", Harness: "codex_cli", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repAlibabaCodex.Providers) != 1 || repAlibabaCodex.Providers[0].Status != StatusUnsupported || repAlibabaCodex.Providers[0].ErrorCode != "usage_unsupported" {
		t.Fatalf("(alibaba, codex_cli) expected unsupported without probing openai, got err=%v rep=%+v", err, repAlibabaCodex)
	}

	// I. Incompatible built-in pair (--vendor openai --harness claude_code) -> exit 1 incompatible_filter!
	_, _, err = Run(context.Background(), Options{Vendor: "openai", Harness: "claude_code", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env})
	var preErr *PreProbeError
	if !errors.As(err, &preErr) || preErr.Code != "incompatible_filter" || preErr.ExitCode != 1 {
		t.Fatalf("(openai, claude_code) expected exit 1 incompatible_filter, got %v", err)
	}

	// J. Disabled external vendor & disabled external harness -> exact plugin_disabled rows!
	repDisV, _, err := Run(context.Background(), Options{Vendor: "disabled-v", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repDisV.Providers) != 1 || repDisV.Providers[0].ID != "disabled-v" || repDisV.Providers[0].ErrorCode != pluginsdk.ErrPluginDisabled {
		t.Fatalf("disabled-v mismatch: err=%v rep=%+v", err, repDisV)
	}
	repDisH, _, err := Run(context.Background(), Options{Harness: "ext-dis-h", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repDisH.Providers) != 1 || repDisH.Providers[0].ID != "ext-dis-h" || repDisH.Providers[0].ErrorCode != pluginsdk.ErrPluginDisabled {
		t.Fatalf("ext-dis-h mismatch: err=%v rep=%+v", err, repDisH)
	}

	// K. Q3 built-in vendor + external harness allowed (openai + ext-h -> unsupported) vs disallowed (anthropic + ext-h -> exit 1 incompatible_vendor).
	repQ3, _, err := Run(context.Background(), Options{Vendor: "openai", Harness: "ext-h", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repQ3.Providers) != 1 || repQ3.Providers[0].Status != StatusUnsupported {
		t.Fatalf("Q3 (openai, ext-h) expected unsupported, got err=%v rep=%+v", err, repQ3)
	}
	_, _, err = Run(context.Background(), Options{Vendor: "anthropic", Harness: "ext-h", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env})
	if !errors.As(err, &preErr) || preErr.Code != pluginsdk.ErrIncompatibleVendor {
		t.Fatalf("Q3 (anthropic, ext-h) expected incompatible_vendor exit 1, got %v", err)
	}

	// Helper to count append-only manifest / usage events in an operation log file.
	countOps := func(logPath string) (manifests, usages int) {
		raw, rerr := os.ReadFile(logPath)
		if rerr != nil {
			return 0, 0
		}
		for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			switch strings.TrimSpace(ln) {
			case "manifest":
				manifests++
			case "usage":
				usages++
			}
		}
		return manifests, usages
	}

	// L. Q4 combined external vendor x external harness (compatible, reciprocal mismatch, harness disallow,
	// post-manifest mismatch, Q4 manifest ID mismatch, combined disabled precedence — asserting full row tuples & EXACT append-only op counts!).
	zm0, zu0 := countOps(zeroOpLog)
	repQ4OK, _, err := Run(context.Background(), Options{Vendor: "zero-v", Harness: "ext-h", Timeout: 15 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repQ4OK.Providers) != 1 || repQ4OK.Providers[0].ID != "zero-v" || repQ4OK.Providers[0].Origin != OriginPlugin || repQ4OK.Providers[0].Vendor != "zero-v" || repQ4OK.Providers[0].Harness != "ext-h" || repQ4OK.Providers[0].Status != StatusOK {
		t.Fatalf("Q4 (zero-v, ext-h) expected ok plugin row, got err=%v rep=%+v", err, repQ4OK)
	}
	if zm1, zu1 := countOps(zeroOpLog); zm1-zm0 != 1 || zu1-zu0 != 1 {
		t.Fatalf("Q4 (zero-v, ext-h) expected exact (+1 manifest, +1 usage), got (+%d, +%d)", zm1-zm0, zu1-zu0)
	}
	// Q4 simultaneous reciprocal mismatch (recip-v disallows ext-h AND ext-h disallows recip-v) -> incompatible_harness wins with 0 exec!
	_, _, err = Run(context.Background(), Options{Vendor: "recip-v", Harness: "ext-h", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env})
	if !errors.As(err, &preErr) || preErr.Code != pluginsdk.ErrIncompatibleHarness || preErr.ExitCode != 1 {
		t.Fatalf("Q4 simultaneous reciprocal mismatch expected incompatible_harness exit 1, got %v", err)
	}
	if _, err := os.Stat(recipMarker); !os.IsNotExist(err) {
		t.Fatalf("Q4 reciprocal mismatch must never execute vendor plugin")
	}
	// Q4 harness-only disallow (dish-v allows all, ext-h disallows dish-v) -> incompatible_vendor exit 1, 0 exec!
	_, _, err = Run(context.Background(), Options{Vendor: "dish-v", Harness: "ext-h", Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env})
	if !errors.As(err, &preErr) || preErr.Code != pluginsdk.ErrIncompatibleVendor || preErr.ExitCode != 1 {
		t.Fatalf("Q4 harness disallow expected incompatible_vendor exit 1, got %v", err)
	}
	if _, err := os.Stat(disallowedHMarker); !os.IsNotExist(err) {
		t.Fatalf("Q4 harness-disallowed vendor must never execute")
	}
	// Q4 post-manifest vendor compatible_harnesses mismatch (static allows both ext-h-all & incompat-v, manifest omits ext-h-all) -> exact (+1 manifest, 0 usage)!
	im0, iu0 := countOps(incompatOpLog)
	repQ4Dyn, _, err := Run(context.Background(), Options{Vendor: "incompat-v", Harness: "ext-h-all", Timeout: 15 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repQ4Dyn.Providers) != 1 || repQ4Dyn.Providers[0].ID != "incompat-v" || repQ4Dyn.Providers[0].Origin != OriginPlugin || repQ4Dyn.Providers[0].Vendor != "incompat-v" || repQ4Dyn.Providers[0].Harness != "ext-h-all" || repQ4Dyn.Providers[0].Status != StatusError || repQ4Dyn.Providers[0].ErrorCode != pluginsdk.ErrIncompatibleHarness {
		t.Fatalf("Q4 post-manifest mismatch expected full tuple incompatible_harness, got err=%v rep=%+v", err, repQ4Dyn)
	}
	if im1, iu1 := countOps(incompatOpLog); im1-im0 != 1 || iu1-iu0 != 0 {
		t.Fatalf("Q4 post-manifest mismatch expected exact (+1 manifest, 0 usage), got (+%d, +%d)", im1-im0, iu1-iu0)
	}
	// Q4 authorized pair manifest identity mismatch (badid-v + ext-h-all -> exact (+1 manifest, 0 usage), full row tuple)!
	bm0, bu0 := countOps(badIDOpLog)
	repBadID, _, err := Run(context.Background(), Options{Vendor: "badid-v", Harness: "ext-h-all", Timeout: 15 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil || len(repBadID.Providers) != 1 || repBadID.Providers[0].ID != "badid-v" || repBadID.Providers[0].Origin != OriginPlugin || repBadID.Providers[0].Vendor != "badid-v" || repBadID.Providers[0].Harness != "ext-h-all" || repBadID.Providers[0].Status != StatusError || repBadID.Providers[0].ErrorCode != pluginsdk.ErrPluginInvalidResponse {
		t.Fatalf("Q4 manifest ID mismatch expected full tuple plugin_invalid_response, got err=%v rep=%+v", err, repBadID)
	}
	if bm1, bu1 := countOps(badIDOpLog); bm1-bm0 != 1 || bu1-bu0 != 0 {
		t.Fatalf("Q4 manifest ID mismatch expected exact (+1 manifest, 0 usage), got (+%d, +%d)", bm1-bm0, bu1-bu0)
	}
	// Combined disabled precedence in Q4 (asserting full row tuple AND 0 executions!):
	for _, tc := range []struct {
		v, h, wantID string
	}{
		{"disabled-v", "ext-h", "disabled-v"},
		{"dish-v", "ext-dis-h", "ext-dis-h"},
		{"disabled-v", "ext-dis-h", "disabled-v"},
	} {
		repDis, _, derr := Run(context.Background(), Options{Vendor: tc.v, Harness: tc.h, Timeout: 5 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
		if derr != nil || len(repDis.Providers) != 1 || repDis.Providers[0].ID != tc.wantID || repDis.Providers[0].Origin != OriginPlugin || repDis.Providers[0].Vendor != tc.v || repDis.Providers[0].Harness != tc.h || repDis.Providers[0].Status != StatusUnavailable || repDis.Providers[0].ErrorCode != pluginsdk.ErrPluginDisabled {
			t.Fatalf("Q4 disabled (%s,%s) expected full tuple id=%s unavailable/plugin_disabled, got err=%v rep=%+v", tc.v, tc.h, tc.wantID, derr, repDis)
		}
	}
	if _, err := os.Stat(disabledVMarker); !os.IsNotExist(err) {
		t.Fatalf("disabled-v must never execute")
	}
	if _, err := os.Stat(disallowedHMarker); !os.IsNotExist(err) {
		t.Fatalf("dish-v under disabled ext-dis-h must never execute")
	}

	// M. Post-start failed usage call with short (<8 byte) forwarded secret MUST withhold sibling summary,
	// whereas pre-start custody failure (never started!) MUST preserve healthy sibling summary!
	repFailShort, _, err := Run(context.Background(), Options{Harness: "ext-h-sib", Timeout: 15 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("ext-h-sib Run: %v", err)
	}
	if sf, ok := findProvider(repFailShort, "short-fail-v"); !ok || sf.Status != StatusUnavailable || sf.ErrorCode != pluginsdk.ErrPluginExecFailed {
		t.Fatalf("expected short-fail-v unavailable/plugin_exec_failed, got %+v", repFailShort.Providers)
	}
	if sib, ok := findProvider(repFailShort, "healthy-sib-v"); !ok || sib.Status != StatusOK || sib.Summary != "" || len(sib.Windows) != 1 {
		t.Fatalf("healthy sibling summary must be withheld when a post-start failed peer received a short forwarded secret, got %+v", sib)
	}
	repPreFail, _, err := Run(context.Background(), Options{Harness: "ext-h-pre", Timeout: 15 * time.Second, CuratorHome: curHome, SystemConfigPath: absSys, Env: env, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("ext-h-pre Run: %v", err)
	}
	if pf, ok := findProvider(repPreFail, "prestart-v"); !ok || pf.Status != StatusError || pf.ErrorCode != pluginsdk.ErrPluginHashMismatch {
		t.Fatalf("expected prestart-v error/plugin_hash_mismatch, got %+v", repPreFail.Providers)
	}
	if sib, ok := findProvider(repPreFail, "healthy-sib-v"); !ok || sib.Status != StatusOK || sib.Summary != "healthy sibling text" {
		t.Fatalf("healthy sibling summary must be PRESERVED when peer failed pre-start (never executed), got %+v", sib)
	}
}

// --- 5. Command-Wide Shared Deadline & Saturated Fan-Out (9, 17, 36 targets) (CR-USAGE-006) ---

func TestSaturatedFanOutSharedDeadlineAndDeterministicAdmission(t *testing.T) {
	base := makePrivateTempDir(t)
	home := filepath.Join(base, "home")
	_ = os.MkdirAll(home, 0o700)
	absSys := filepath.Join(base, "absent-sys.json")

	// A. Pre-cancelled context fails cleanly before probing without executing any provider.
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	if _, _, err := Run(preCtx, Options{
		Timeout:          5 * time.Second,
		CuratorHome:      filepath.Join(base, "cur-precancel"),
		SystemConfigPath: absSys,
		Env:              []string{"PATH=/usr/bin:/bin", "HOME=" + home},
	}); err == nil {
		t.Fatalf("expected pre-cancelled Run to fail immediately")
	}

	// B. Exact 9, 17, 36 total target saturation: ALL 4 built-ins + first 4 slow plugins
	// are instrumented with markers, proving ALL 8 admitted slots ran and EXACTLY 1 / 9 / 28
	// queued targets NEVER started, strictly within satTimeout + teardownGrace!
	for _, tc := range []struct {
		pluginCount int
		wantQueued  int
	}{
		{5, 1},   // 4 + 5 = 9 total -> 8 admitted, 1 queued
		{13, 9},  // 4 + 13 = 17 total -> 8 admitted, 9 queued
		{32, 28}, // 4 + 32 = 36 total -> 8 admitted, 28 queued
	} {
		t.Run(fmt.Sprintf("targets_%d_queued_%d", tc.pluginCount+4, tc.wantQueued), func(t *testing.T) {
			curHome := filepath.Join(base, fmt.Sprintf("cur-q-%d", tc.pluginCount))
			builtInBinDir := filepath.Join(base, fmt.Sprintf("bbin-q-%d", tc.pluginCount))
			plugBinDir := filepath.Join(base, fmt.Sprintf("pbin-q-%d", tc.pluginCount))
			markerDir := filepath.Join(base, fmt.Sprintf("markers-q-%d", tc.pluginCount))
			_ = os.MkdirAll(builtInBinDir, 0o700)
			_ = os.MkdirAll(plugBinDir, 0o700)
			_ = os.MkdirAll(markerDir, 0o700)
			builtInNames := []string{"agy", "claude", "codex", "muse"}
			for _, name := range builtInNames {
				mPath := filepath.Join(markerDir, "builtin-"+name)
				writeStubScript(t, builtInBinDir, name, fmt.Sprintf("#!/bin/sh\n: > %q\nsleep 25\n", mPath))
			}
			vendors := map[string]any{}
			for i := 0; i < tc.pluginCount; i++ {
				id := fmt.Sprintf("zz-slow-%02d", i)
				mPath := filepath.Join(markerDir, id)
				pBin, pSum := writeStubScript(t, plugBinDir, id, fmt.Sprintf("#!/bin/sh\n: > %q\nsleep 25\n", mPath))
				vendors[id] = map[string]any{"binary": pBin, "sha256": pSum, "timeout_seconds": 15}
			}
			writeUserConfig(t, curHome, map[string]any{"vendors": vendors})

			const satTimeout = 8 * time.Second
			start := time.Now()
			rep, _, err := Run(context.Background(), Options{
				Timeout:          satTimeout,
				CuratorHome:      curHome,
				SystemConfigPath: absSys,
				Env:              []string{"PATH=" + builtInBinDir + ":/usr/bin:/bin", "HOME=" + home},
				Now:              func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) },
			})
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("Run saturated: %v", err)
			}
			maxAllowed := satTimeout + teardownGrace
			if elapsed > maxAllowed {
				t.Fatalf("saturated %d targets took %s (strict max allowed %s = timeout + teardownGrace)", tc.pluginCount+4, elapsed, maxAllowed)
			}
			if len(rep.Providers) != tc.pluginCount+4 || !rep.Partial {
				t.Fatalf("expected %d providers with partial=true, got len=%d partial=%v", tc.pluginCount+4, len(rep.Providers), rep.Partial)
			}
			// Verify ALL 4 built-ins (slots 0..3) AND zz-slow-00..03 (slots 4..7) = EXACTLY 8 admitted!
			admitted := 0
			for _, name := range builtInNames {
				if _, statErr := os.Stat(filepath.Join(markerDir, "builtin-"+name)); statErr != nil {
					t.Fatalf("admitted built-in slot %s marker missing: %v", name, statErr)
				}
				admitted++
			}
			queuedUnstarted := 0
			for i := 0; i < tc.pluginCount; i++ {
				id := fmt.Sprintf("zz-slow-%02d", i)
				pr, ok := findProvider(rep, id)
				if !ok || pr.Status != StatusUnavailable || pr.ErrorCode != pluginsdk.ErrPluginTimeout {
					t.Fatalf("%s expected unavailable/plugin_timeout, got %+v", id, pr)
				}
				_, statErr := os.Stat(filepath.Join(markerDir, id))
				if i < 4 {
					if statErr != nil {
						t.Fatalf("admitted slot %s marker missing: %v", id, statErr)
					}
					admitted++
				} else {
					if !os.IsNotExist(statErr) {
						t.Fatalf("queued target %s must NEVER have started under saturation", id)
					}
					queuedUnstarted++
				}
			}
			if admitted != MaxConcurrentProbes || queuedUnstarted != tc.wantQueued {
				t.Fatalf("admitted=%d (want %d), queuedUnstarted=%d (want %d)", admitted, MaxConcurrentProbes, queuedUnstarted, tc.wantQueued)
			}
		})
	}

	// C. Multi-stage deadline non-reset (mathematically distinguishing shared 3.0s budget from
	// per-stage reset which would take >= 5.0s, with stage admission markers!) AND delayed-drain
	// absolute wall-clock ceiling proof!
	t.Run("multi_stage_deadline_never_resets", func(t *testing.T) {
		msBin := filepath.Join(base, "bin-multistage")
		msCur := filepath.Join(base, "cur-multistage")
		_ = os.MkdirAll(msBin, 0o700)
		agyS1 := filepath.Join(base, "ms-agy-ver")
		agyS2 := filepath.Join(base, "ms-agy-help")
		agyS3 := filepath.Join(base, "ms-agy-quota")
		writeStubScript(t, msBin, "agy", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then : > %q; sleep 1.5; echo "1.5.21"; exit 0; fi
if [ "$1" = "--help" ]; then : > %q; sleep 1.5; echo "--output-format --mode --print-timeout --print=<p>"; exit 0; fi
: > %q
sleep 15
`, agyS1, agyS2, agyS3))
		plugS1 := filepath.Join(base, "ms-plug-manifest")
		plugS2 := filepath.Join(base, "ms-plug-usage")
		pSlowMS, sSlowMS := writeStubScript(t, msBin, "plug-ms", fmt.Sprintf(`#!/bin/sh
read -r req
case "$req" in
  *'"op":"manifest"'*)
    : > %q
    sleep 3.0
    printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"ms-v","display_name":"MS","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"models":[{"id":"m1","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":true}}\n'
    ;;
  *'"op":"usage"'*)
    : > %q
    sleep 15
    ;;
esac
`, plugS1, plugS2))
		writeUserConfig(t, msCur, map[string]any{
			"vendors": map[string]any{
				"ms-v": map[string]any{"binary": pSlowMS, "sha256": sSlowMS, "timeout_seconds": 15},
			},
		})
		// Shared 6.0s budget: if the final stage reset to a fresh 6.0s, elapsed would be
		// >= 9.0s (agy: 1.5+1.5+6.0; plugin: 3.0+6.0). Using resetProofCap = 7.5s (strictly
		// below wgWaitDeadline = 7.9s!) AND asserting actual worker completion before fallback
		// mathematically excludes both per-stage reset and wgWaitDeadline masking!
		const budget = 6 * time.Second
		const resetProofCap = 7500 * time.Millisecond
		var stageDoneMu sync.Mutex
		agyWorkerDone := false
		startAgy := time.Now()
		repAgy, _, err := Run(context.Background(), Options{
			Harness:          "antigravity",
			Timeout:          budget,
			CuratorHome:      msCur,
			SystemConfigPath: absSys,
			Env:              []string{"PATH=" + msBin + ":/usr/bin:/bin", "HOME=" + home},
			execHooks: execHooks{
				beforeWorkerReturn: func() {
					stageDoneMu.Lock()
					agyWorkerDone = true
					stageDoneMu.Unlock()
				},
			},
		})
		if err != nil || len(repAgy.Providers) != 1 || repAgy.Providers[0].ErrorCode != "probe_timeout" {
			t.Fatalf("multi-stage agy expected probe_timeout, got err=%v rep=%+v", err, repAgy)
		}
		stageDoneMu.Lock()
		gotAgyDone := agyWorkerDone
		stageDoneMu.Unlock()
		if !gotAgyDone {
			t.Fatalf("multi-stage agy worker must have completed before wgWaitDeadline fallback")
		}
		if _, err := os.Stat(agyS1); err != nil {
			t.Fatalf("agy --version stage marker missing: %v", err)
		}
		if _, err := os.Stat(agyS2); err != nil {
			t.Fatalf("agy --help stage marker missing: %v", err)
		}
		if _, err := os.Stat(agyS3); err != nil {
			t.Fatalf("agy quota stage marker missing (stage 3 must have started): %v", err)
		}
		if elapsed := time.Since(startAgy); elapsed >= resetProofCap {
			t.Fatalf("multi-stage agy took %s >= %s (would permit per-stage reset: 1.5+1.5+6.0=9.0s)", elapsed, resetProofCap)
		}
		plugWorkerDone := false
		startPlug := time.Now()
		repPlug, _, err := Run(context.Background(), Options{
			Vendor:           "ms-v",
			Timeout:          budget,
			CuratorHome:      msCur,
			SystemConfigPath: absSys,
			Env:              []string{"PATH=" + msBin + ":/usr/bin:/bin", "HOME=" + home},
			execHooks: execHooks{
				beforeWorkerReturn: func() {
					stageDoneMu.Lock()
					plugWorkerDone = true
					stageDoneMu.Unlock()
				},
			},
		})
		if err != nil || len(repPlug.Providers) != 1 || repPlug.Providers[0].ErrorCode != pluginsdk.ErrPluginTimeout {
			t.Fatalf("multi-stage plugin expected plugin_timeout, got err=%v rep=%+v", err, repPlug)
		}
		stageDoneMu.Lock()
		gotPlugDone := plugWorkerDone
		stageDoneMu.Unlock()
		if !gotPlugDone {
			t.Fatalf("multi-stage plugin worker must have completed before wgWaitDeadline fallback")
		}
		if _, err := os.Stat(plugS1); err != nil {
			t.Fatalf("plugin manifest stage marker missing: %v", err)
		}
		if _, err := os.Stat(plugS2); err != nil {
			t.Fatalf("plugin usage stage marker missing (stage 2 must have started): %v", err)
		}
		if elapsed := time.Since(startPlug); elapsed >= resetProofCap {
			t.Fatalf("multi-stage plugin took %s >= %s (would permit per-stage reset)", elapsed, resetProofCap)
		}

		// Delayed drain + delayed scratch cleanup + delayed worker unwind at aggregate
		// expiry: shared absolute teardown ceiling + 250ms reserve + bounded wgWaitDeadline
		// MUST bound total Run() strictly to <= timeout + teardownGrace with zero races!
		holdCh := make(chan struct{})
		cleanupHoldCh := make(chan struct{})
		workerHoldCh := make(chan struct{})
		workerDoneCh := make(chan struct{})
		cleanupDoneCh := make(chan struct{})
		var cleanupOnce sync.Once
		var workerOnce sync.Once
		var releaseOnce sync.Once
		releaseHooks := func() {
			releaseOnce.Do(func() {
				close(holdCh)
				close(cleanupHoldCh)
				close(workerHoldCh)
			})
		}
		defer func() {
			releaseHooks()
			select {
			case <-cleanupDoneCh:
			case <-time.After(2 * time.Second):
			}
			select {
			case <-workerDoneCh:
			case <-time.After(2 * time.Second):
			}
		}()
		writeStubScript(t, msBin, "claude", "#!/bin/sh\nsleep 25\n")
		const drainBudget = 1500 * time.Millisecond
		startDrain := time.Now()
		repDrain, _, err := Run(context.Background(), Options{
			Harness:          "claude_code",
			Timeout:          drainBudget,
			CuratorHome:      msCur,
			SystemConfigPath: absSys,
			Env:              []string{"PATH=" + msBin + ":/usr/bin:/bin", "HOME=" + home},
			execHooks: execHooks{
				holdTeardownDrain: holdCh,
				beforeScratchCleanup: func(string) {
					<-cleanupHoldCh
					cleanupOnce.Do(func() { close(cleanupDoneCh) })
				},
				beforeWorkerReturn: func() {
					<-workerHoldCh
					workerOnce.Do(func() { close(workerDoneCh) })
				},
			},
		})
		elapsedDrain := time.Since(startDrain)
		releaseHooks()
		if err != nil || len(repDrain.Providers) != 1 || repDrain.Providers[0].ErrorCode != "probe_timeout" {
			t.Fatalf("delayed drain+cleanup+worker expected probe_timeout, got err=%v rep=%+v", err, repDrain)
		}
		if elapsedDrain > drainBudget+teardownGrace {
			t.Fatalf("delayed drain+cleanup+worker exceeded strict shared absolute deadline: %s > %s", elapsedDrain, drainBudget+teardownGrace)
		}

		// Delayed finalization (Options.Now stalling 300ms past hardDeadline after worker
		// held through hardDeadline-100ms): MUST fail closed with PreProbeError probe_timeout
		// strictly bounded at hardDeadline!
		finHoldCh := make(chan struct{})
		nowHoldCh := make(chan struct{})
		finWorkerDoneCh := make(chan struct{})
		var finWorkerOnce sync.Once
		var finReleaseOnce sync.Once
		releaseFin := func() {
			finReleaseOnce.Do(func() {
				close(finHoldCh)
				close(nowHoldCh)
			})
		}
		defer func() {
			releaseFin()
			select {
			case <-finWorkerDoneCh:
			case <-time.After(2 * time.Second):
			}
		}()
		startFin := time.Now()
		_, _, finErr := Run(context.Background(), Options{
			Harness:          "claude_code",
			Timeout:          drainBudget,
			CuratorHome:      msCur,
			SystemConfigPath: absSys,
			Env:              []string{"PATH=" + msBin + ":/usr/bin:/bin", "HOME=" + home},
			Now: func() time.Time {
				<-nowHoldCh
				return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
			},
			execHooks: execHooks{
				beforeWorkerReturn: func() {
					<-finHoldCh
					finWorkerOnce.Do(func() { close(finWorkerDoneCh) })
				},
			},
		})
		elapsedFin := time.Since(startFin)
		releaseFin()
		var finPreErr *PreProbeError
		if !errors.As(finErr, &finPreErr) || finPreErr.Code != "probe_timeout" || finPreErr.ExitCode != 1 {
			t.Fatalf("delayed finalization expected PreProbeError probe_timeout/1, got %v", finErr)
		}
		if elapsedFin > drainBudget+teardownGrace+100*time.Millisecond {
			t.Fatalf("delayed finalization overran hardDeadline: %s > %s", elapsedFin, drainBudget+teardownGrace+100*time.Millisecond)
		}
	})

	// D. Preserved completed row under saturation: fast claude completes ok while remaining queued slow targets never start!
	t.Run("fast_claude_preserved_under_saturation", func(t *testing.T) {
		fastBinDir := filepath.Join(base, "bin-fast-sat")
		curHome := filepath.Join(base, "cur-fast-sat")
		markerDir := filepath.Join(base, "markers-fast-sat")
		_ = os.MkdirAll(fastBinDir, 0o700)
		_ = os.MkdirAll(markerDir, 0o700)
		for _, name := range []string{"agy", "codex", "muse"} {
			writeStubScript(t, fastBinDir, name, "#!/bin/sh\nsleep 25\n")
		}
		writeStubScript(t, fastBinDir, "claude", `#!/bin/sh
printf '{"num_turns":0,"duration_api_ms":0,"is_error":false,"result":"You are currently using your subscription to power your Claude Code usage\\nCurrent session: 10%% used - resets Dec 28 at 5:00pm (UTC)\\nCurrent week (all models): 20%% used - resets Jan 2 at 12:00am (UTC)\\n"}\n'
`)
		vendors := map[string]any{}
		for i := 0; i < 12; i++ {
			id := fmt.Sprintf("zz-slow-%02d", i)
			pBin, pSum := writeStubScript(t, fastBinDir, id, fmt.Sprintf("#!/bin/sh\n: > %q\nsleep 25\n", filepath.Join(markerDir, id)))
			vendors[id] = map[string]any{"binary": pBin, "sha256": pSum, "timeout_seconds": 15}
		}
		writeUserConfig(t, curHome, map[string]any{"vendors": vendors})

		const satTimeout = 6 * time.Second
		start := time.Now()
		rep, _, err := Run(context.Background(), Options{
			Timeout:          satTimeout,
			CuratorHome:      curHome,
			SystemConfigPath: absSys,
			Env:              []string{"PATH=" + fastBinDir + ":/usr/bin:/bin", "HOME=" + home},
			Now:              func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) },
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Run fast+saturated: %v", err)
		}
		if elapsed > satTimeout+teardownGrace {
			t.Fatalf("fast+saturated took %s (max %s)", elapsed, satTimeout+teardownGrace)
		}
		if cr, ok := findProvider(rep, "claude"); !ok || cr.Status != StatusOK {
			t.Fatalf("expected fast claude row ok preserved under saturation, got %+v", cr)
		}
		// Since claude freed 1 slot, zz-slow-00..04 (5 plugins) ran while zz-slow-05..11 (7 plugins) NEVER started!
		for i := 5; i < 12; i++ {
			id := fmt.Sprintf("zz-slow-%02d", i)
			if _, err := os.Stat(filepath.Join(markerDir, id)); !os.IsNotExist(err) {
				t.Fatalf("queued target %s must never have started", id)
			}
		}
	})
}

// --- 6. Secret Redaction Matrix, Post-Transform Table Cell Audit, Display Width & 65-Window / 512 KiB Trim ---

func TestPrivacyFirewallSecretMatrixTableWidthAndBudgetTrimming(t *testing.T) {
	// A. Exhaustive secret pattern matrix -> privacy_violation.
	leaks := []string{
		"tok 1//0gAbCdEfGhIjKlMnOpQrStUvWxYz0123456789_abcd",
		"key AIzaSyD-1234567890abcdef1234567890abcde",
		"key sk-1234567890abcdef",
		"key ghp_1234567890abcdef",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ",
		"Bearer my-secret-header",
		"Cookie: session=xyz",
		"user@example.com",
		"192.0.2.23",
		"[2001:db8::1]",
		"/Users/operator/.codex",
		"opaqueTokenValue9876543210ABC",
		"ctrl\x1b[31mred",
		"c1\u009b31mred",
		"bidi\u202erev",
	}
	for _, sample := range leaks {
		p := ProviderUsage{
			ID: "acme", Origin: OriginPlugin, Status: StatusOK, Authenticated: AuthUnknown,
			Summary: sample, Windows: []UsageWindow{},
		}
		AuditProviderUsage(&p, nil, false)
		if p.Status != StatusError || p.ErrorCode != "privacy_violation" || p.Summary != "" {
			t.Fatalf("secret sample %q bypassed AuditProviderUsage: %+v", sample, p)
		}
	}

	// B. Exact forwarded secret variants (raw, URL, base64 std/raw/url) + post-transform table audit!
	sec := "MyCustomSecret!77"
	variants, hasShort := ExpandSecretVariants([]string{sec})
	if hasShort {
		t.Fatalf("17-char secret should not be flagged short")
	}
	for name, encoded := range map[string]string{
		"raw":    sec,
		"url":    url.QueryEscape(sec),
		"b64std": base64.StdEncoding.EncodeToString([]byte(sec)),
		"b64raw": base64.RawStdEncoding.EncodeToString([]byte(sec)),
		"b64url": base64.URLEncoding.EncodeToString([]byte(sec)),
		"b64ru":  base64.RawURLEncoding.EncodeToString([]byte(sec)),
	} {
		p := ProviderUsage{ID: "acme", Origin: OriginPlugin, Status: StatusOK, Authenticated: AuthUnknown, Summary: "tier " + encoded, Windows: []UsageWindow{}}
		AuditProviderUsage(&p, variants, false)
		if p.Status != StatusError || p.ErrorCode != "privacy_violation" {
			t.Fatalf("variant %s (%q) bypassed exact secret check", name, encoded)
		}
	}
	// Post-transform table audit catches combining-mark split secret EVEN IF injected straight into FormatTable!
	var buf bytes.Buffer
	trickRep := UsageReport{
		Protocol: ProtocolVersion, Provider: ProviderName, Schema: SchemaV1,
		GeneratedAt: "2026-12-28T12:00:00Z", TimeoutMS: 5000,
		Providers: []ProviderUsage{{
			ID: "acme", Origin: OriginPlugin, Status: StatusOK, Authenticated: AuthUnknown,
			Summary: "MyCu\u0301stomSecret!77", Windows: []UsageWindow{},
		}},
	}
	if err := FormatTable(&buf, trickRep, variants); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), sec) || !strings.Contains(buf.String(), "[redacted]") {
		t.Fatalf("post-transform table audit missed combining-mark secret: %q", buf.String())
	}

	// C. DisplayCellWidth & SanitizeTableCell with CJK wide chars, Misc Technical U+231A (⌚),
	// Kana Supplement U+1B000 (𛀀), combining marks (Mn/Me/Mc), CSI U+009B, AND post-redaction column clamping!
	if got := DisplayCellWidth("日本語"); got != 6 {
		t.Fatalf("expected CJK cell width 6, got %d", got)
	}
	if got := DisplayCellWidth("\u231A"); got != 2 {
		t.Fatalf("expected U+231A East Asian Wide width 2, got %d", got)
	}
	if got := DisplayCellWidth("\U0001B000"); got != 2 {
		t.Fatalf("expected U+1B000 East Asian Wide width 2, got %d", got)
	}
	san := SanitizeTableCell("a\u0301\u0903b\u009b31m日本語テスト", 10)
	if DisplayCellWidth(san) > 10 || strings.ContainsRune(san, '\u009b') || strings.ContainsRune(san, '\u0301') || strings.ContainsRune(san, '\u0903') {
		t.Fatalf("SanitizeTableCell width/strip violation: %q (width=%d)", san, DisplayCellWidth(san))
	}
	// Redacting into narrow columns (colRemaining=9, colUsed=8) MUST stay within exact column width!
	if got := auditRenderedCell("sk-secret1234", colRemaining, nil); DisplayCellWidth(got) > colRemaining {
		t.Fatalf("redacted colRemaining cell %q exceeded width %d", got, colRemaining)
	}
	if got := auditRenderedCell("sk-secret1234", colUsed, nil); DisplayCellWidth(got) > colUsed {
		t.Fatalf("redacted colUsed cell %q exceeded width %d", got, colUsed)
	}

	// C2. Exhaustive audit of ALL 74 static (status, error_code) pairs: EVERY static refusal
	// MUST survive AuditProviderUsage AND ValidateUsageReport without turning into privacy_violation!
	allStatusMaps := map[string]map[string]bool{
		StatusUnsupported:     validUnsupportedCodes,
		StatusUnauthenticated: validUnauthenticatedCodes,
		StatusUnavailable:     validUnavailableCodes,
		StatusError:           validErrorCodes,
	}
	staticChecked := 0
	for st, codes := range allStatusMaps {
		for code := range codes {
			row := staticErrorRow("probe-row", OriginBuiltin, "openai", "codex_cli", "codex", st, code)
			AuditProviderUsage(&row, nil, false)
			if row.Status != st || row.ErrorCode != code {
				t.Fatalf("static refusal %s/%s was mutated by AuditProviderUsage to %s/%s (hint=%q)", st, code, row.Status, row.ErrorCode, StaticHintForCode(code))
			}
			repOne := UsageReport{
				Protocol: ProtocolVersion, Provider: ProviderName, Schema: SchemaV1,
				GeneratedAt: "2026-12-28T12:00:00Z", TimeoutMS: 5000, Partial: true,
				Providers: []ProviderUsage{row},
			}
			if err := ValidateUsageReport(repOne, time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)); err != nil {
				t.Fatalf("static refusal %s/%s failed ValidateUsageReport: %v", st, code, err)
			}
			staticChecked++
		}
	}
	if staticChecked != 74 {
		t.Fatalf("expected 74 static status/code pairs checked, got %d", staticChecked)
	}

	// C3. Differential safe-text Unicode parity (50\u202f% valid; \u061c, \u202e, \u2028 rejected).
	if HasUnsafeChars("50\u202f% remaining") {
		t.Fatalf("U+202F narrow no-break space must be allowed for Go/schema parity")
	}
	for _, badU := range []string{"bad\u061c", "bad\u202e", "bad\u2028", "bad\u009b"} {
		if !HasUnsafeChars(badU) {
			t.Fatalf("unsafe Unicode %q must be rejected", badU)
		}
	}

	// D. 65-window independent cardinality tail trim + sub-second RFC3339Nano exact TTL boundary
	// + clock skew against serialized generated_at + 512 KiB exact framed cap!
	now := time.Date(2026, 12, 28, 12, 10, 0, 500_000_000, time.UTC) // 12:10:00.500Z!
	exactTTL := ProviderUsage{
		ID: "a-fresh", Origin: OriginBuiltin, Status: StatusOK, Authenticated: AuthYes,
		ObservedAt: "2026-12-28T12:00:00.500Z", TTLS: 600, Windows: []UsageWindow{},
	}
	pastTTL := ProviderUsage{
		ID: "b-stale", Origin: OriginBuiltin, Status: StatusOK, Authenticated: AuthYes,
		ObservedAt: "2026-12-28T12:00:00.499Z", TTLS: 600, Windows: []UsageWindow{},
	}
	enforceRowClockAndStaleness(&exactTTL, now)
	enforceRowClockAndStaleness(&pastTTL, now)
	if exactTTL.Stale || !pastTTL.Stale {
		t.Fatalf("sub-second RFC3339Nano TTL boundary mismatch: exactTTL.Stale=%v (want false) pastTTL.Stale=%v (want true)", exactTTL.Stale, pastTTL.Stale)
	}
	// Clock skew against serialized generated_at (even if caller passes a different `now` to ValidateUsageReport!).
	skewRow := ProviderUsage{
		ID: "c-skew", Origin: OriginBuiltin, Status: StatusOK, Authenticated: AuthYes,
		ObservedAt: formatUTC(now.Add(providerquota.ClockTolerance + time.Millisecond)), TTLS: 600, Windows: []UsageWindow{},
	}
	skewRep := UsageReport{
		Protocol: ProtocolVersion, Provider: ProviderName, Schema: SchemaV1,
		GeneratedAt: formatUTC(now), TimeoutMS: 5000, Providers: []ProviderUsage{skewRow},
	}
	if err := ValidateUsageReport(skewRep, now.Add(time.Hour)); err == nil {
		t.Fatalf("ValidateUsageReport must check clock skew against serialized generated_at, not caller now")
	}
	enforceRowClockAndStaleness(&skewRow, now)
	if skewRow.Status != StatusError || skewRow.ErrorCode != "clock_skew" {
		t.Fatalf("expected per-row clock_skew conversion, got %+v", skewRow)
	}

	ws := make([]UsageWindow, 65)
	for i := 0; i < 65; i++ {
		ws[i] = UsageWindow{ID: fmt.Sprintf("w-%02d", i)}
	}
	rep65 := UsageReport{
		Protocol: ProtocolVersion, Provider: ProviderName, Schema: SchemaV1,
		GeneratedAt: formatUTC(now), TimeoutMS: 5000,
		Providers: []ProviderUsage{{
			ID: "codex", Origin: OriginBuiltin, Status: StatusOK, Authenticated: AuthYes,
			ObservedAt: "2026-12-28T12:05:00Z", TTLS: 600, Windows: ws,
		}},
	}
	EnforceUsageReportBudget(&rep65, func(r *UsageReport) { AuditReport(r, nil, false) })
	if !rep65.Truncated || !rep65.Partial || len(rep65.Providers[0].Windows) != 64 || rep65.Providers[0].Windows[63].ID != "w-63" || rep65.Providers[0].ObservedAt != "2026-12-28T12:05:00Z" {
		t.Fatalf("65-window tail trim / timestamp retention failed: %+v", rep65)
	}
	if err := ValidateUsageReport(rep65, now); err != nil {
		t.Fatalf("ValidateUsageReport failed on trimmed 65-window report: %v", err)
	}

	// Oversized 512 KiB report trims cleanly to <= 524,288 framed bytes!
	bigProvs := make([]ProviderUsage, 64)
	for i := 0; i < 64; i++ {
		wlist := make([]UsageWindow, 64)
		for j := 0; j < 64; j++ {
			wlist[j] = UsageWindow{
				ID:    fmt.Sprintf("w-%02d", j),
				Label: strings.Repeat("x", 100),
				Pool:  strings.Repeat("y", 100),
			}
		}
		bigProvs[i] = ProviderUsage{
			ID: fmt.Sprintf("p-%02d", i), Origin: OriginBuiltin, Status: StatusOK, Authenticated: AuthYes,
			Windows: wlist,
		}
	}
	bigRep := UsageReport{
		Protocol: ProtocolVersion, Provider: ProviderName, Schema: SchemaV1,
		GeneratedAt: formatUTC(now), TimeoutMS: 5000, Providers: bigProvs,
	}
	EnforceUsageReportBudget(&bigRep, func(r *UsageReport) { AuditReport(r, nil, false) })
	rawBig, err := EncodeUsageJSONLine(&bigRep)
	if err != nil || len(rawBig) > MaxUsageReportBytes || !bigRep.Truncated || !bigRep.Partial {
		t.Fatalf("512 KiB budget failed: len=%d trunc=%v partial=%v err=%v", len(rawBig), bigRep.Truncated, bigRep.Partial, err)
	}
	if err := ValidateUsageReport(bigRep, now); err != nil {
		t.Fatalf("ValidateUsageReport failed on 512 KiB trimmed report: %v", err)
	}

	// Verify unmapped plugin error fallback is schema-valid unavailable/plugin_exec_failed!
	st, code := MapPluginError(errors.New("unmapped internal error"))
	if st != StatusUnavailable || code != pluginsdk.ErrPluginExecFailed || !ValidStatusErrorCode(st, code) {
		t.Fatalf("plugin fallback must be schema-valid unavailable/plugin_exec_failed, got %s/%s", st, code)
	}
}

// Verify providerquota.Refusal unused-import safeguard & non-collapsible home display omission.
func TestNonCollapsibleHomeDisplayOmittedAndUnknownBuiltInFallback(t *testing.T) {
	base := makePrivateTempDir(t)
	home := filepath.Join(base, "home")
	outside := filepath.Join(base, "outside-codex")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(outside, 0o700)

	env := []string{"HOME=" + home, "CODEX_HOME=" + outside}
	roots, err := BuildProtectedRoots(env, filepath.Join(base, "cur"))
	if err != nil {
		t.Fatal(err)
	}
	id, err := resolveIdentityFromEnv("codex", codex.New(), env, roots)
	if err != nil {
		t.Fatalf("resolveIdentityFromEnv: %v", err)
	}
	if id == nil || id.HomeDisplay != "" {
		t.Fatalf("expected non-collapsible outside CODEX_HOME to omit HomeDisplay, got %+v", id)
	}
	st, code := MapBuiltInRefusal(providerquota.Reason(errors.New("unexpected")))
	if st != StatusError || code != "read_failure" || !ValidStatusErrorCode(st, code) {
		t.Fatalf("built-in fallback invalid: %s/%s", st, code)
	}
}
