package runtimeusage

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/relux-works/curator-runtime-go/internal/launchenv"
	"github.com/relux-works/curator-runtime-go/internal/provideridentity"
	"github.com/relux-works/curator-runtime-go/internal/runtimeenv"
	"github.com/relux-works/curator-runtime-go/pkg/agentic"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/agy"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/claude"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/codex"
	"github.com/relux-works/curator-runtime-go/pkg/agentic/systems/muse"
	"github.com/relux-works/curator-runtime-go/pkg/extplugin"
)

const (
	maxSymlinkHops     = 40
	maxResolveQueueLen = 4096
)

// ErrProtectedRootUnresolved signals that a protected root's ancestry or leaf
// symlink could not be resolved safely (e.g. symlink loop or stat error).
var ErrProtectedRootUnresolved = errors.New("protected root ancestry unresolved")

type ownedHarnessRoot struct {
	owner string
	path  string
}

// ProtectedRoots holds the immutable union of all lexical AND physical-target
// harness credential/config/data roots computed before any filesystem access
// (SPEC-006 CR-USAGE-004 #1), preserving per-harness ownership so cross-harness
// exact or nested symlink/home collisions always fail closed.
type ProtectedRoots struct {
	harnessRoots []string
	ownedRoots   []ownedHarnessRoot
	configRoots  []string
}

// BuildProtectedRoots constructs the immutable protected-root inventory using
// context.Background().
func BuildProtectedRoots(callerEnv []string, curatorHome string) (*ProtectedRoots, error) {
	return BuildProtectedRootsContext(context.Background(), callerEnv, curatorHome)
}

// BuildProtectedRootsContext constructs the immutable protected-root inventory
// from the original caller environment and dynamic agentic.Default declarations,
// resolving both ancestor and leaf symlink targets strictly via Lstat/Readlink
// without opening or listing inside any root, while honoring ctx cancellation.
func BuildProtectedRootsContext(ctx context.Context, callerEnv []string, curatorHome string) (*ProtectedRoots, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	envHome := resolveCallerHome(callerEnv)
	museSubdir := string(muse.New().ID())
	codexOwner := extplugin.CanonicalHarnessKey(string(codex.New().ID()))
	claudeOwner := extplugin.CanonicalHarnessKey(string(claude.New().ID()))
	agyOwner := extplugin.CanonicalHarnessKey(string(agy.New().ID()))
	museOwner := extplugin.CanonicalHarnessKey(museSubdir)

	type rawOwned struct {
		owner string
		path  string
	}
	rawHarness := make([]rawOwned, 0, 24)
	addRaw := func(owner, p string) {
		p = strings.TrimSpace(p)
		if p != "" {
			rawHarness = append(rawHarness, rawOwned{owner: owner, path: p})
		}
	}
	if envHome != "" {
		addRaw(codexOwner, joinRawPath(envHome, ".codex"))
		addRaw(claudeOwner, joinRawPath(envHome, ".claude"))
		addRaw(agyOwner, joinRawPath(envHome, ".gemini"))
		addRaw(museOwner, joinRawPath(envHome, ".config", museSubdir))
		addRaw(museOwner, joinRawPath(envHome, ".local", "share", museSubdir))
		addRaw(museOwner, joinRawPath(envHome, ".local", "state", museSubdir))
		addRaw(museOwner, joinRawPath(envHome, ".cache", museSubdir))
	}
	for _, sysID := range agentic.Default.IDs() {
		sys, ok := agentic.Default.Lookup(sysID)
		if !ok {
			continue
		}
		owner := extplugin.CanonicalHarnessKey(string(sysID))
		caps := sys.Capabilities()
		if caps.HomeEnvVar != "" {
			addRaw(owner, launchenv.Value(callerEnv, caps.HomeEnvVar))
		}
		addRaw(owner, caps.DefaultHome)
	}
	envOwnerPairs := []struct{ key, owner string }{
		{"CODEX_HOME", codexOwner},
		{"CLAUDE_CONFIG_DIR", claudeOwner},
		{"ANTIGRAVITY_HOME", agyOwner},
		{"ANTIGRAVITY_APP_DATA_DIR", agyOwner},
		{"MUSE_HOME", museOwner},
		{"MUSE_CONFIG_DIR", museOwner},
		{"MUSE_AUTH_PATH", museOwner},
		{"MUSE_SESSIONS_DIR", museOwner},
	}
	for _, kv := range envOwnerPairs {
		addRaw(kv.owner, launchenv.Value(callerEnv, kv.key))
	}
	if gHome := strings.TrimSpace(launchenv.Value(callerEnv, "GEMINI_CLI_HOME")); gHome != "" {
		addRaw(agyOwner, gHome)
		addRaw(agyOwner, joinRawPath(gHome, ".gemini"))
	}
	for _, xdgKey := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"} {
		if xdg := strings.TrimSpace(launchenv.Value(callerEnv, xdgKey)); xdg != "" {
			addRaw(museOwner, joinRawPath(xdg, museSubdir))
		}
	}

	harnessSet := map[string]struct{}{}
	ownedSet := map[ownedHarnessRoot]struct{}{}
	for _, raw := range rawHarness {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		expanded, err := expandTildeWithHome(raw.path, envHome)
		if err != nil {
			continue
		}
		rawAbs, err := toRawAbsPath(expanded)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrProtectedRootUnresolved, err)
		}
		lex := trimTrailingSep(filepath.Clean(rawAbs))
		harnessSet[lex] = struct{}{}
		ownedSet[ownedHarnessRoot{owner: raw.owner, path: lex}] = struct{}{}
		phys, err := resolvePathPhysicalNoOpen(rawAbs)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrProtectedRootUnresolved, err)
		}
		harnessSet[phys] = struct{}{}
		ownedSet[ownedHarnessRoot{owner: raw.owner, path: phys}] = struct{}{}
	}

	harnessRoots := make([]string, 0, len(harnessSet))
	for r := range harnessSet {
		harnessRoots = append(harnessRoots, r)
	}
	slices.Sort(harnessRoots)

	ownedRoots := make([]ownedHarnessRoot, 0, len(ownedSet))
	for r := range ownedSet {
		ownedRoots = append(ownedRoots, r)
	}
	slices.SortFunc(ownedRoots, func(a, b ownedHarnessRoot) int {
		if a.owner != b.owner {
			return strings.Compare(a.owner, b.owner)
		}
		return strings.Compare(a.path, b.path)
	})

	configSet := map[string]struct{}{}
	if ch := strings.TrimSpace(curatorHome); ch != "" {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		expanded, err := expandTildeWithHome(ch, envHome)
		if err != nil {
			return nil, fmt.Errorf("%w: curator home: %v", ErrProtectedRootUnresolved, err)
		}
		rawAbs, err := toRawAbsPath(expanded)
		if err != nil {
			return nil, fmt.Errorf("%w: curator home: %v", ErrProtectedRootUnresolved, err)
		}
		lex := trimTrailingSep(filepath.Clean(rawAbs))
		configSet[lex] = struct{}{}
		phys, err := resolvePathPhysicalNoOpen(rawAbs)
		if err != nil {
			return nil, fmt.Errorf("%w: curator home: %v", ErrProtectedRootUnresolved, err)
		}
		configSet[phys] = struct{}{}
	}
	configRoots := make([]string, 0, len(configSet))
	for r := range configSet {
		configRoots = append(configRoots, r)
	}
	slices.Sort(configRoots)

	return &ProtectedRoots{
		harnessRoots: harnessRoots,
		ownedRoots:   ownedRoots,
		configRoots:  configRoots,
	}, nil
}

// OwnerCollidesWithOtherHarness reports whether ANY registered lexical or
// physical root belonging to owner overlaps any protected root belonging to a
// DIFFERENT harness owner (covering readers like Muse whose effective homes
// come from MUSE_* / XDG_*_HOME/muse rather than Capabilities.HomeEnvVar).
func (p *ProtectedRoots) OwnerCollidesWithOtherHarness(owner string) bool {
	if p == nil || owner == "" {
		return false
	}
	for _, mine := range p.ownedRoots {
		if mine.owner != owner {
			continue
		}
		for _, other := range p.ownedRoots {
			if other.owner == owner {
				continue
			}
			if pathWithin(other.path, mine.path) || pathWithin(mine.path, other.path) {
				return true
			}
		}
	}
	return false
}

// resolveEffectiveScratchParent computes the exact raw scratch parent directory
// from callerEnv (TMPDIR if non-empty, otherwise os.TempDir()) ONCE before B10
// without lexically folding ".." before symlink resolution.
func resolveEffectiveScratchParent(callerEnv []string) string {
	if v := strings.TrimSpace(launchenv.Value(callerEnv, "TMPDIR")); v != "" {
		return trimTrailingSep(v)
	}
	return trimTrailingSep(os.TempDir())
}

// CollidesWithOtherHarness reports whether a harness home (lexical or physical
// canonical target) overlaps any protected root belonging to a DIFFERENT harness.
func (p *ProtectedRoots) CollidesWithOtherHarness(owner, lex, canonical string) bool {
	if p == nil {
		return false
	}
	for _, entry := range p.ownedRoots {
		if entry.owner == owner {
			continue
		}
		if pathWithin(entry.path, canonical) || pathWithin(canonical, entry.path) ||
			pathWithin(entry.path, lex) || pathWithin(lex, entry.path) {
			return true
		}
	}
	return false
}

// AllForBinary returns every lexical and physical root (harness + config) to
// pass as providerquota.Request.ForbiddenRoots.
func (p *ProtectedRoots) AllForBinary() []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.harnessRoots)+len(p.configRoots))
	out = append(out, p.harnessRoots...)
	out = append(out, p.configRoots...)
	return out
}

// HarnessRoots returns a defensive copy of all harness credential/config/data roots.
func (p *ProtectedRoots) HarnessRoots() []string {
	if p == nil {
		return nil
	}
	return slices.Clone(p.harnessRoots)
}

// CollidesWithHarnessRoot reports whether candidate (lexically, after resolving
// the cleaned lexical path, OR after resolving raw ancestor and leaf symlink
// targets without opening inside any root) resides inside any harness protected root.
func (p *ProtectedRoots) CollidesWithHarnessRoot(candidate string) (bool, error) {
	if p == nil || strings.TrimSpace(candidate) == "" {
		return false, nil
	}
	return collidesWithRoots(p.harnessRoots, candidate)
}

// CollidesWithAnyProtectedRoot reports whether candidate (lexically, after
// resolving the cleaned lexical path, OR after resolving raw ancestor and leaf
// symlink targets without opening inside any root) resides inside ANY protected
// harness or config root (AllForBinary).
func (p *ProtectedRoots) CollidesWithAnyProtectedRoot(candidate string) (bool, error) {
	if p == nil || strings.TrimSpace(candidate) == "" {
		return false, nil
	}
	return collidesWithRoots(p.AllForBinary(), candidate)
}

func collidesWithRoots(roots []string, candidate string) (bool, error) {
	rawAbs, err := toRawAbsPath(strings.TrimSpace(candidate))
	if err != nil {
		return true, fmt.Errorf("%w: %v", ErrProtectedRootUnresolved, err)
	}
	lex := trimTrailingSep(filepath.Clean(rawAbs))
	for _, root := range roots {
		if pathWithin(root, lex) {
			return true, nil
		}
	}
	physLex, err := resolvePathPhysicalNoOpen(lex)
	if err != nil {
		return true, fmt.Errorf("%w: %v", ErrProtectedRootUnresolved, err)
	}
	for _, root := range roots {
		if pathWithin(root, physLex) {
			return true, nil
		}
	}
	physRaw, err := resolvePathPhysicalNoOpen(rawAbs)
	if err != nil {
		return true, fmt.Errorf("%w: %v", ErrProtectedRootUnresolved, err)
	}
	for _, root := range roots {
		if pathWithin(root, physRaw) {
			return true, nil
		}
	}
	return false, nil
}

// joinRawPath concatenates path elements with the OS path separator WITHOUT
// calling filepath.Clean so intervening symlinks are evaluated before "..".
func joinRawPath(parts ...string) string {
	out := ""
	sep := string(filepath.Separator)
	for _, p := range parts {
		if p == "" {
			continue
		}
		if out == "" {
			out = p
			continue
		}
		if strings.HasSuffix(out, sep) {
			out += strings.TrimLeft(p, sep)
		} else {
			out += sep + strings.TrimLeft(p, sep)
		}
	}
	return out
}

func toRawAbsPath(p string) (string, error) {
	if filepath.IsAbs(p) {
		return p, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return joinRawPath(wd, p), nil
}

func splitRawPathComponents(p string) []string {
	raw := strings.Split(p, string(filepath.Separator))
	out := make([]string, 0, len(raw))
	for _, comp := range raw {
		if comp != "" {
			out = append(out, comp)
		}
	}
	return out
}

// resolvePathPhysicalNoOpen resolves symlinks across all existing components of
// absPath (ancestors AND leaf) using strictly Lstat + Readlink (never Open or
// ReadDir), evaluating each component left-to-right BEFORE consuming ".." so
// POSIX symlink+.. chains (e.g. /t/jump/../.claude where /t/jump -> /t/home/child)
// resolve physically to /t/home/.claude. Bounds symlink hops at maxSymlinkHops
// and queue growth at maxResolveQueueLen.
func resolvePathPhysicalNoOpen(absPath string) (string, error) {
	if !filepath.IsAbs(absPath) {
		return "", fmt.Errorf("non-absolute path %q", absPath)
	}
	vol := filepath.VolumeName(absPath)
	rest := strings.TrimPrefix(absPath, vol)
	queue := splitRawPathComponents(rest)
	if len(queue) > maxResolveQueueLen {
		return "", errors.New("path component limit exceeded")
	}
	resolved := make([]string, 0, len(queue))
	hops := 0

	buildResolved := func(comps []string) string {
		if len(comps) == 0 {
			return vol + string(filepath.Separator)
		}
		return vol + string(filepath.Separator) + strings.Join(comps, string(filepath.Separator))
	}

	for len(queue) > 0 {
		part := queue[0]
		queue = queue[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}
		candidate := buildResolved(append(resolved, part))
		info, err := os.Lstat(candidate)
		if err != nil {
			if os.IsNotExist(err) {
				resolved = append(resolved, part)
				continue
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = append(resolved, part)
			continue
		}
		hops++
		if hops > maxSymlinkHops {
			return "", errors.New("symlink limit exceeded")
		}
		target, err := os.Readlink(candidate)
		if err != nil {
			return "", err
		}
		if target == "" {
			return "", errors.New("empty symlink target")
		}
		var targetComps []string
		if filepath.IsAbs(target) {
			vol = filepath.VolumeName(target)
			resolved = resolved[:0]
			targetComps = splitRawPathComponents(strings.TrimPrefix(target, vol))
		} else {
			targetComps = splitRawPathComponents(target)
		}
		if len(targetComps)+len(queue) > maxResolveQueueLen {
			return "", errors.New("symlink path expansion limit exceeded")
		}
		next := make([]string, 0, len(targetComps)+len(queue))
		next = append(next, targetComps...)
		next = append(next, queue...)
		queue = next
	}
	return buildResolved(resolved), nil
}

func pathWithin(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func trimTrailingSep(p string) string {
	for len(p) > 1 && os.IsPathSeparator(p[len(p)-1]) {
		p = p[:len(p)-1]
	}
	return p
}

func resolveCallerHome(env []string) string {
	if h := strings.TrimSpace(launchenv.Value(env, "HOME")); h != "" {
		return trimTrailingSep(h)
	}
	if env == nil {
		if h, err := os.UserHomeDir(); err == nil && h != "" {
			return trimTrailingSep(h)
		}
	}
	return ""
}

func expandTildeWithHome(p, envHome string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, "~"+string(filepath.Separator)) {
		return p, nil
	}
	if envHome == "" || !filepath.IsAbs(envHome) {
		return "", errors.New("HOME is required to expand ~")
	}
	if p == "~" {
		return envHome, nil
	}
	return joinRawPath(envHome, p[2:]), nil
}

// resolveIdentityFromEnv resolves a built-in harness Identity strictly from
// callerEnv (never ambient os.UserHomeDir when callerEnv is provided) without
// opening or listing inside the home directory, refusing cross-harness symlink
// targets (SPEC-006 CR-USAGE-004 #4).
func resolveIdentityFromEnv(runtimeID string, sys agentic.System, callerEnv []string, roots *ProtectedRoots) (*provideridentity.Identity, error) {
	owner := extplugin.CanonicalHarnessKey(string(sys.ID()))
	// Always validate every effective per-reader root (including readers like
	// Muse whose home/data roots are XDG/MUSE_* rather than Caps.HomeEnvVar)
	// against all OTHER harness owners BEFORE any execution!
	if roots != nil && roots.OwnerCollidesWithOtherHarness(owner) {
		return nil, errors.New("protected_root")
	}

	caps := sys.Capabilities()
	if strings.TrimSpace(caps.HomeEnvVar) == "" && strings.TrimSpace(caps.DefaultHome) == "" {
		return nil, nil
	}
	envHome := resolveCallerHome(callerEnv)
	raw := ""
	if caps.HomeEnvVar != "" {
		raw = strings.TrimSpace(launchenv.Value(callerEnv, caps.HomeEnvVar))
	}
	if raw == "" {
		raw = strings.TrimSpace(caps.DefaultHome)
	}
	if raw == "" {
		return nil, errors.New("home_invalid")
	}
	expanded, err := expandTildeWithHome(raw, envHome)
	if err != nil || !filepath.IsAbs(expanded) {
		return nil, errors.New("home_invalid")
	}
	lex := trimTrailingSep(filepath.Clean(expanded))
	canonical, err := resolvePathPhysicalNoOpen(expanded)
	if err != nil {
		return nil, errors.New("protected_root")
	}
	// Refuse exact or nested collision with any DIFFERENT harness's protected
	// root (preserving same-harness symlink aliases such as CODEX_HOME -> real dir).
	if roots != nil && roots.CollidesWithOtherHarness(owner, lex, canonical) {
		return nil, errors.New("protected_root")
	}

	homeDisplay := ""
	if envHome != "" && filepath.IsAbs(envHome) {
		canonEnvHome, err := resolvePathPhysicalNoOpen(envHome)
		if err != nil {
			canonEnvHome = envHome
		}
		if canonical == canonEnvHome {
			homeDisplay = "~"
		} else if strings.HasPrefix(canonical, canonEnvHome+string(filepath.Separator)) {
			homeDisplay = SafeHomeDisplay("~" + canonical[len(canonEnvHome):])
		}
	}
	return &provideridentity.Identity{
		Key:         provideridentity.Key(runtimeID, canonical),
		Provider:    runtimeID,
		Home:        canonical,
		HomeDisplay: homeDisplay,
	}, nil
}

// ExtractDeniedPointerKeys inspects callerEnv for indirect runtimeenv
// credential pointer variables and returns both the pointer variables and their
// named targets so no child baseline or usage grant can ever forward them.
func ExtractDeniedPointerKeys(callerEnv []string) map[string]bool {
	denied := map[string]bool{
		runtimeenv.AppServerTokenNameEnv:      true,
		runtimeenv.SessionManagerTokenNameEnv: true,
	}
	for _, ptrKey := range []string{runtimeenv.AppServerTokenNameEnv, runtimeenv.SessionManagerTokenNameEnv} {
		if target := strings.TrimSpace(launchenv.Value(callerEnv, ptrKey)); target != "" {
			denied[target] = true
		}
	}
	return denied
}

// SanitizeProxyURL validates that raw is an authority-only http/https proxy URL
// with zero userinfo, zero credential-bearing path/query/fragment, and zero
// control characters (SPEC-006 CR-USAGE-004 #2).
func SanitizeProxyURL(raw string) (string, bool) {
	if raw == "" || strings.TrimSpace(raw) != raw || HasUnsafeChars(raw) || strings.ContainsAny(raw, " \t") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return "", false
	}
	if u.Path != "" && u.Path != "/" {
		return "", false
	}
	host := u.Hostname()
	if host == "" {
		return "", false
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", false
		}
	}
	return raw, true
}

// SanitizeNoProxy validates raw against a closed comma-separated host, IP,
// CIDR, or wildcard grammar with zero credentials or control characters.
func SanitizeNoProxy(raw string) (string, bool) {
	if raw == "" || HasUnsafeChars(raw) || strings.ContainsAny(raw, "@=?#/") && !strings.Contains(raw, "/") {
		return "", false
	}
	if strings.ContainsAny(raw, "@=?#") {
		return "", false
	}
	parts := strings.Split(raw, ",")
	cleaned := make([]string, 0, len(parts))
	for _, part := range parts {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		if !validNoProxyEntry(tok) {
			return "", false
		}
		cleaned = append(cleaned, tok)
	}
	if len(cleaned) == 0 {
		return "", false
	}
	return strings.Join(cleaned, ","), true
}

func validNoProxyEntry(tok string) bool {
	if tok == "*" {
		return true
	}
	if strings.Contains(tok, "/") {
		_, _, err := net.ParseCIDR(tok)
		return err == nil
	}
	host := tok
	if strings.HasPrefix(tok, "[") {
		h, portStr, err := net.SplitHostPort(tok)
		if err == nil {
			if port, perr := strconv.Atoi(portStr); perr != nil || port < 1 || port > 65535 {
				return false
			}
			host = h
		} else {
			host = strings.TrimSuffix(strings.TrimPrefix(tok, "["), "]")
		}
	} else if strings.Count(tok, ":") == 1 {
		h, portStr, err := net.SplitHostPort(tok)
		if err != nil {
			return false
		}
		if port, perr := strconv.Atoi(portStr); perr != nil || port < 1 || port > 65535 {
			return false
		}
		host = h
	}
	if net.ParseIP(host) != nil {
		return true
	}
	host = strings.TrimPrefix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if !ok || ((i == 0 || i == len(label)-1) && c == '-') {
				return false
			}
		}
	}
	return true
}

// FilterProtectedPathEntries strips PATH segments that lexically or physically
// reside inside any protected harness or config root (such as
// $ANTIGRAVITY_APP_DATA_DIR/bin prepended by a managed seat shell) strictly
// before bare-name PATH discovery, without opening or stating inside any
// protected root. Returns allProtected=true when rawPath contained at least one
// segment and every segment collided with a protected root (caller MUST fail
// closed with protected_root).
func FilterProtectedPathEntries(rawPath string, roots *ProtectedRoots) (string, bool) {
	if roots == nil || rawPath == "" {
		return rawPath, false
	}
	segs := filepath.SplitList(rawPath)
	kept := make([]string, 0, len(segs))
	sawProtected := false
	for _, seg := range segs {
		checkDir := seg
		if checkDir == "" {
			wd, err := os.Getwd()
			if err != nil {
				sawProtected = true
				continue
			}
			checkDir = wd
		}
		collides, err := roots.CollidesWithAnyProtectedRoot(checkDir)
		if err != nil || collides {
			sawProtected = true
			continue
		}
		kept = append(kept, seg)
	}
	if len(kept) == 0 && sawProtected {
		return "", true
	}
	return strings.Join(kept, string(filepath.ListSeparator)), false
}

// BuildBinaryResolutionEnv produces the minimal resolution-only environment
// handed to providerquota.ResolveBinary / QuotaPlan (keeping
// CODEX_MANAGED_PACKAGE_ROOT strictly out of child execution env).
func BuildBinaryResolutionEnv(sys agentic.System, callerEnv []string) []string {
	env, _ := BuildBinaryResolutionEnvChecked(sys, callerEnv, nil)
	return env
}

// BuildBinaryResolutionEnvChecked produces the minimal resolution-only
// environment for bare-name PATH discovery while filtering out inherited PATH
// segments that reside inside ProtectedRoots (never weakening explicit binary
// path overrides, CODEX_MANAGED_PACKAGE_ROOT, or ForbiddenRoots inside
// providerquota.ResolveBinary). Returns allPathProtected=true when every PATH
// segment collided with a protected root.
func BuildBinaryResolutionEnvChecked(sys agentic.System, callerEnv []string, roots *ProtectedRoots) ([]string, bool) {
	out := make([]string, 0, 4)
	if v, ok := launchenv.Lookup(callerEnv, "PATH"); ok {
		filtered, allProtected := FilterProtectedPathEntries(v, roots)
		if allProtected {
			return nil, true
		}
		out = append(out, "PATH="+filtered)
	}
	if v, ok := launchenv.Lookup(callerEnv, "HOME"); ok {
		out = append(out, "HOME="+v)
	}
	if _, isCodex := sys.(*codex.System); isCodex {
		if v := strings.TrimSpace(launchenv.Value(callerEnv, "CODEX_MANAGED_PACKAGE_ROOT")); v != "" {
			out = append(out, "CODEX_MANAGED_PACKAGE_ROOT="+v)
		}
	}
	return out, false
}

var childBaseEnvAllowlist = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TERM", "TZ",
	"LANG", "LC_ALL", "LC_COLLATE", "LC_CTYPE", "LC_MESSAGES",
	"LC_MONETARY", "LC_NUMERIC", "LC_TIME", "SSL_CERT_FILE", "SSL_CERT_DIR",
}

var xdgEnvAllowlist = []string{
	"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
}

// BuildChildEnv builds a minimal, non-secret child execution environment for
// one built-in quota probe using exact-name allowlists, authority-only proxy
// forwarding, indirect pointer subtraction, per-harness non-secret config vars,
// and forced non-interactive overrides (SPEC-006 CR-USAGE-004 #2).
func BuildChildEnv(sys agentic.System, callerEnv []string, canonicalHome string, roots *ProtectedRoots, denied map[string]bool) []string {
	env := make([]string, 0, 28)
	for _, k := range childBaseEnvAllowlist {
		if denied[k] {
			continue
		}
		if v, ok := launchenv.Lookup(callerEnv, k); ok {
			env = agentic.SetEnvValue(env, k, v)
		}
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if denied[k] {
			continue
		}
		if raw := strings.TrimSpace(launchenv.Value(callerEnv, k)); raw != "" {
			if clean, ok := SanitizeProxyURL(raw); ok {
				env = agentic.SetEnvValue(env, k, clean)
			}
		}
	}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		if denied[k] {
			continue
		}
		if raw := strings.TrimSpace(launchenv.Value(callerEnv, k)); raw != "" {
			if clean, ok := SanitizeNoProxy(raw); ok {
				env = agentic.SetEnvValue(env, k, clean)
			}
		}
	}

	switch sys.(type) {
	case *codex.System:
		if canonicalHome != "" {
			env = agentic.SetEnvValue(env, "CODEX_HOME", canonicalHome)
		}
	case *claude.System:
		if strings.TrimSpace(launchenv.Value(callerEnv, "CLAUDE_CONFIG_DIR")) != "" && canonicalHome != "" {
			env = agentic.SetEnvValue(env, "CLAUDE_CONFIG_DIR", canonicalHome)
		}
	case *agy.System:
		for _, k := range []string{"ANTIGRAVITY_HOME", "ANTIGRAVITY_APP_DATA_DIR", "GEMINI_CLI_HOME"} {
			if denied[k] {
				continue
			}
			if v := strings.TrimSpace(launchenv.Value(callerEnv, k)); v != "" && filepath.IsAbs(v) && !HasUnsafeChars(v) {
				if physV, perr := resolvePathPhysicalNoOpen(v); perr == nil {
					env = agentic.SetEnvValue(env, k, physV)
				}
			}
		}
		env = appendSafeXDGEnv(env, callerEnv, extplugin.CanonicalHarnessKey(string(agy.New().ID())), roots, denied)
		// On quota execution (--print=/usage), forward caller's
		// AGY_CLI_FORCE_FILE_TOKEN_STORAGE verbatim (omitted when unset so native
		// macOS Keychain auth works; forwarded when set to "true" by isolated
		// seats/tests). Preflight (--version/--help) always pins it to "true".
		spec := agy.ManagedHomeSpec()
		if spec.ForcedCredentialEnvVar != "" && !denied[spec.ForcedCredentialEnvVar] {
			if v, ok := launchenv.LookupEffective(callerEnv, spec.ForcedCredentialEnvVar); ok && !HasUnsafeChars(v) {
				env = agentic.SetEnvValue(env, spec.ForcedCredentialEnvVar, v)
			}
		}
		env = agentic.SetEnvValue(env, "AGY_CLI_DISABLE_AUTO_UPDATE", "true")
	case *muse.System:
		env = appendSafeXDGEnv(env, callerEnv, extplugin.CanonicalHarnessKey(string(muse.New().ID())), roots, denied)
		env = agentic.SetEnvValue(env, "MUSE_NO_AUTO_UPDATE", "1")
	}

	// Pin non-interactive browser suppression LAST so nothing can override it.
	env = agentic.SetEnvValue(env, "BROWSER", "/usr/bin/false")
	env = agentic.SetEnvValue(env, "NO_BROWSER", "1")
	return env
}

func appendSafeXDGEnv(env, callerEnv []string, owner string, roots *ProtectedRoots, denied map[string]bool) []string {
	museSubdir := string(muse.New().ID())
	museOwner := extplugin.CanonicalHarnessKey(museSubdir)
	for _, k := range xdgEnvAllowlist {
		if denied[k] {
			continue
		}
		v := strings.TrimSpace(launchenv.Value(callerEnv, k))
		if v == "" || !filepath.IsAbs(v) || HasUnsafeChars(v) {
			continue
		}
		physV, perr := resolvePathPhysicalNoOpen(v)
		if perr != nil {
			continue
		}
		if roots != nil {
			collides, err := roots.CollidesWithHarnessRoot(v)
			if err != nil || collides {
				continue
			}
			// Also reject when the effective <XDG>/<muse> subdirectory resolves
			// into another harness's protected root (e.g. symlinked XDG_DATA_HOME/muse).
			if owner == museOwner {
				sub := joinRawPath(v, museSubdir)
				physSub, serr := resolvePathPhysicalNoOpen(sub)
				if serr != nil || roots.CollidesWithOtherHarness(owner, trimTrailingSep(filepath.Clean(sub)), physSub) {
					continue
				}
			}
		}
		env = agentic.SetEnvValue(env, k, physV)
	}
	return env
}

// BuildPluginUsageBaseEnv builds an explicit non-ambient baseline env for
// usage-pipeline external vendor plugin manifest and usage invocations,
// subtracting indirect pointer targets and all configured credential names
// before pinning browser suppression (SPEC-006 CR-USAGE-005 #2).
func BuildPluginUsageBaseEnv(callerEnv []string, denied map[string]bool, configuredCredKeys map[string]bool) []string {
	allow := []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL"}
	out := make([]string, 0, len(allow)+2)
	for _, k := range allow {
		if denied[k] || configuredCredKeys[k] {
			continue
		}
		if v, ok := launchenv.Lookup(callerEnv, k); ok {
			out = append(out, k+"="+v)
		}
	}
	out = append(out, "BROWSER=/usr/bin/false", "NO_BROWSER=1")
	return out
}
