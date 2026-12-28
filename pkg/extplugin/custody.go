// Package extplugin implements Curator Runtime's host-side external plugin
// registry loader (B10 two-layer system+user authentication), TOCTOU-hardened
// binary custody & private 0700 staging, Setpgid bounded stdio execution,
// 4-quadrant launch composition, and merged guide probing (SPEC-004 & SPEC-005).
package extplugin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"golang.org/x/sys/unix"
)

const (
	maxPluginBinaryBytes = 128 * 1024 * 1024 // 128 MiB
	maxConfigFileBytes   = 1024 * 1024       // 1 MiB
)

// StagedBinary owns a verified, private 0700 staged executable copy.
type StagedBinary struct {
	Path   string
	SHA256 string
}

// Cleanup unlinks the staged executable copy.
func (s *StagedBinary) Cleanup() {
	if s == nil || s.Path == "" {
		return
	}
	_ = os.Remove(s.Path)
	s.Path = ""
}

// openParentDirWalk traverses path's parent directory chain from "/" using
// openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) + fstat, honoring macOS
// root-owned system aliases (/etc, /tmp, /var -> private/*).
//
// When requireRootOwned is true (system config), every component must be owned
// by uid 0 and non-group/world-writable. Otherwise every component must be owned
// by uid 0 or geteuid(), non-immediate ancestors may be root-owned sticky 01777
// (e.g. /tmp), and the immediate parent must satisfy (mode & 0o022) == 0.
func openParentDirWalk(absPath string, requireRootOwned bool) (parentFD int, base string, err error) {
	if err := pluginsdk.ValidateAbsCleanPath(absPath); err != nil {
		return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, err.Error(), "")
	}
	parts := strings.Split(strings.TrimPrefix(absPath, "/"), "/")
	if len(parts) < 1 {
		return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, "empty path segments", "")
	}
	dirParts := parts[:len(parts)-1]
	base = parts[len(parts)-1]
	if base == "" || base == "." || base == ".." {
		return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, "invalid path basename", "")
	}

	euid := uint32(os.Geteuid())
	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("open /: %v", err), "")
	}
	closeCur := func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
			curFD = -1
		}
	}

	var rootSt unix.Stat_t
	if err := unix.Fstat(curFD, &rootSt); err != nil {
		closeCur()
		return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("fstat /: %v", err), "")
	}
	if rootSt.Uid != 0 || (rootSt.Mode&0o022) != 0 {
		closeCur()
		return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPermissionsUntrust, "root directory ownership/mode untrusted", "")
	}

	for i, seg := range dirParts {
		isImmediateParent := i == len(dirParts)-1
		nextFD, openErr := openDirComponent(curFD, seg, i == 0)
		if openErr != nil {
			closeCur()
			return -1, "", openErr
		}
		var st unix.Stat_t
		if err := unix.Fstat(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			closeCur()
			return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("fstat ancestor %q: %v", seg, err), "")
		}
		if (st.Mode & unix.S_IFMT) != unix.S_IFDIR {
			_ = unix.Close(nextFD)
			closeCur()
			return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("ancestor %q is not a directory", seg), "")
		}
		if requireRootOwned {
			if st.Uid != 0 {
				_ = unix.Close(nextFD)
				closeCur()
				return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("system ancestor %q not owned by root", seg), "")
			}
			if (st.Mode & 0o022) != 0 {
				_ = unix.Close(nextFD)
				closeCur()
				return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPermissionsUntrust, fmt.Sprintf("system ancestor %q is group/world writable", seg), "")
			}
		} else {
			if st.Uid != 0 && st.Uid != euid {
				_ = unix.Close(nextFD)
				closeCur()
				return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("ancestor %q owned by untrusted uid %d", seg, st.Uid), "")
			}
			writable := (st.Mode & 0o022) != 0
			rootSticky := st.Uid == 0 && (st.Mode&unix.S_ISVTX) != 0
			if writable && (isImmediateParent || !rootSticky) {
				_ = unix.Close(nextFD)
				closeCur()
				return -1, "", pluginsdk.NewPluginError(pluginsdk.ErrPluginPermissionsUntrust, fmt.Sprintf("ancestor %q has untrusted writable mode %#o", seg, st.Mode&0o7777), "")
			}
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}
	return curFD, base, nil
}

// openDirComponent opens a directory child with O_NOFOLLOW, translating macOS
// root-owned top-level aliases (/etc, /tmp, /var -> /private/<seg>) strictly
// when lstat proves the alias is owned by root and points to private/<seg>.
func openDirComponent(parentFD int, seg string, topLevel bool) (int, error) {
	fd, err := unix.Openat(parentFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		return fd, nil
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		if runtime.GOOS == "darwin" && topLevel && (seg == "etc" || seg == "tmp" || seg == "var") {
			var lst unix.Stat_t
			if lerr := unix.Fstatat(parentFD, seg, &lst, unix.AT_SYMLINK_NOFOLLOW); lerr == nil && lst.Uid == 0 && (lst.Mode&unix.S_IFMT) == unix.S_IFLNK {
				target, rerr := os.Readlink("/" + seg)
				if rerr == nil && (target == "private/"+seg || target == "/private/"+seg) {
					privFD, perr := unix.Openat(parentFD, "private", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
					if perr != nil {
						return -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("open /private: %v", perr), "")
					}
					var pst unix.Stat_t
					if serr := unix.Fstat(privFD, &pst); serr != nil || pst.Uid != 0 || (pst.Mode&0o022) != 0 {
						_ = unix.Close(privFD)
						return -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, "/private ownership/mode untrusted", "")
					}
					realFD, r2err := unix.Openat(privFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
					_ = unix.Close(privFD)
					if r2err == nil {
						return realFD, nil
					}
					return -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("open /private/%s: %v", seg, r2err), "")
				}
			}
		}
		return -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginSymlinkRejected, fmt.Sprintf("symlink rejected at directory component %q", seg), "")
	}
	if errors.Is(err, unix.ENOENT) {
		return -1, os.ErrNotExist
	}
	return -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("open ancestor %q: %v", seg, err), "")
}

// readTrustedConfigFile reads a configuration file (system or user) using
// openat+fstat custody enforcement and returns (bytes, exists, error).
func readTrustedConfigFile(absPath string, requireRootOwned bool) ([]byte, bool, error) {
	// For explicit non-/etc test paths, return absent when Lstat reports ENOENT
	// without failing on non-root parent test directories; canonical /etc paths
	// ALWAYS walk root-owned ancestors first so an untrusted /etc symlink fails closed.
	if requireRootOwned && !strings.HasPrefix(absPath, "/etc/") && absPath != "/etc" {
		if _, err := os.Lstat(absPath); errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
	}
	parentFD, base, err := openParentDirWalk(absPath, requireRootOwned)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = unix.Close(parentFD) }()

	fd, err := unix.Openat(parentFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, false, nil
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, false, pluginsdk.NewPluginError(pluginsdk.ErrPluginSymlinkRejected, fmt.Sprintf("config file %q is a symlink", absPath), "")
		}
		return nil, false, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("open config %q: %v", absPath, err), "")
	}
	f := os.NewFile(uintptr(fd), absPath)
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, false, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("fstat config %q: %v", absPath, err), "")
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return nil, false, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("config %q is not a regular file", absPath), "")
	}
	euid := uint32(os.Geteuid())
	if requireRootOwned {
		if st.Uid != 0 || (st.Mode&0o022) != 0 {
			return nil, false, pluginsdk.NewPluginError(pluginsdk.ErrPluginPermissionsUntrust, fmt.Sprintf("system config %q ownership/mode untrusted", absPath), "")
		}
	} else {
		if (st.Uid != 0 && st.Uid != euid) || (st.Mode&0o022) != 0 {
			return nil, false, pluginsdk.NewPluginError(pluginsdk.ErrPluginPermissionsUntrust, fmt.Sprintf("user config %q ownership/mode untrusted", absPath), "")
		}
	}
	if st.Size > maxConfigFileBytes {
		return nil, false, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("config %q exceeds 1 MiB limit", absPath), "")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, false, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("read config %q: %v", absPath, err), "")
	}
	if len(raw) > maxConfigFileBytes {
		return nil, false, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("config %q exceeds 1 MiB limit", absPath), "")
	}
	return raw, true, nil
}

// VerifyAndStageBinary enforces CR-VPLUG-001 / CR-HPLUG-001 binary custody:
// ancestor openat+fstat walk, O_NOFOLLOW leaf open, regular file, nlink == 1,
// uid == 0 || euid, non-group/world-writable, no setuid/setgid, owner-exec,
// 0 < size <= 128 MiB, stream-copy + SHA-256 verification into a verified 0700
// staging directory, and mandatory dead-PID stale file cleanup.
func VerifyAndStageBinary(curatorHome, binaryPath, expectedSHA256 string) (*StagedBinary, error) {
	return VerifyAndStageBinaryContext(context.Background(), curatorHome, binaryPath, expectedSHA256)
}

// VerifyAndStageBinaryContext enforces TOCTOU-hardened binary custody while
// observing ctx cancellation across staging copy chunks (CR-VPLUG-001/002).
func VerifyAndStageBinaryContext(ctx context.Context, curatorHome, binaryPath, expectedSHA256 string) (*StagedBinary, error) {
	if err := ctx.Err(); err != nil {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginTimeout, "plugin staging cancelled", "")
	}
	if err := pluginsdk.ValidateSHA256Pin(expectedSHA256); err != nil {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginHashMismatch, err.Error(), "")
	}
	parentFD, base, err := openParentDirWalk(binaryPath, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("plugin binary parent not found: %s", binaryPath), "")
		}
		return nil, err
	}
	defer func() { _ = unix.Close(parentFD) }()

	fd, err := unix.Openat(parentFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginSymlinkRejected, fmt.Sprintf("plugin binary %q is a symlink", binaryPath), "")
		}
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("open plugin binary %q: %v", binaryPath, err), "")
	}
	srcFile := os.NewFile(uintptr(fd), binaryPath)
	defer func() { _ = srcFile.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("fstat plugin binary: %v", err), "")
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, "plugin binary is not a regular file", "")
	}
	if st.Nlink != 1 {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginHardlinkRejected, fmt.Sprintf("plugin binary has nlink=%d (expected 1)", st.Nlink), "")
	}
	euid := uint32(os.Geteuid())
	if st.Uid != 0 && st.Uid != euid {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("plugin binary owned by untrusted uid %d", st.Uid), "")
	}
	if (st.Mode&0o022) != 0 || (st.Mode&(unix.S_ISUID|unix.S_ISGID)) != 0 || (st.Mode&0o100) == 0 {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginPermissionsUntrust, fmt.Sprintf("plugin binary has untrusted mode %#o", st.Mode&0o7777), "")
	}
	if st.Size <= 0 || st.Size > maxPluginBinaryBytes {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginBinaryTooLarge, fmt.Sprintf("plugin binary size %d out of bounds (1..%d)", st.Size, maxPluginBinaryBytes), "")
	}

	stageDir, stageDirFD, err := openOrCreateStagingDir(curatorHome)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(stageDirFD) }()

	// Mandatory dead-PID stale staged-binary sweep (CR-VPLUG-001 #5).
	sweepStaleStagedBinaries(stageDirFD, stageDir)

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginExecFailed, "random staging name failed", "")
	}
	stageName := fmt.Sprintf("exec-%d-%s.bin", os.Getpid(), hex.EncodeToString(rnd[:]))
	dstFD, err := unix.Openat(stageDirFD, stageName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o700)
	if err != nil {
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginExecFailed, fmt.Sprintf("create staged binary: %v", err), "")
	}
	stagePath := filepath.Join(stageDir, stageName)
	dstFile := os.NewFile(uintptr(dstFD), stagePath)

	hasher := sha256.New()
	written, copyErr := copyWithContext(ctx, io.MultiWriter(dstFile, hasher), io.LimitReader(srcFile, maxPluginBinaryBytes+1))
	closeErr := dstFile.Close()
	if copyErr != nil || closeErr != nil {
		_ = unix.Unlinkat(stageDirFD, stageName, 0)
		if errors.Is(copyErr, context.Canceled) || errors.Is(copyErr, context.DeadlineExceeded) {
			return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginTimeout, "plugin staging cancelled before exec", "")
		}
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginExecFailed, fmt.Sprintf("stage plugin binary copy failed: %v", copyErr), "")
	}
	if written <= 0 || written > maxPluginBinaryBytes {
		_ = unix.Unlinkat(stageDirFD, stageName, 0)
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginBinaryTooLarge, "staged plugin binary exceeded 128 MiB", "")
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if actual != expectedSHA256 {
		_ = unix.Unlinkat(stageDirFD, stageName, 0)
		return nil, pluginsdk.NewPluginError(pluginsdk.ErrPluginHashMismatch, fmt.Sprintf("plugin sha256 mismatch: expected %s, got %s", expectedSHA256, actual), "update registered sha256 pin if binary changed intentionally")
	}
	return &StagedBinary{Path: stagePath, SHA256: actual}, nil
}

// VerifyLaunchBinaryCustody enforces CR-HPLUG-004 #4 custody checks on an
// external harness plugin's returned plan_launch.binary (distinct from Q1
// built-in canonicalized binary resolution).
func VerifyLaunchBinaryCustody(binaryPath string) error {
	parentFD, base, err := openParentDirWalk(binaryPath, false)
	if err != nil {
		var pe *pluginsdk.PluginError
		if errors.As(err, &pe) {
			return pluginsdk.NewPluginError(pluginsdk.ErrLaunchBinaryUntrusted, pe.Message, "")
		}
		return pluginsdk.NewPluginError(pluginsdk.ErrLaunchBinaryUntrusted, err.Error(), "")
	}
	defer func() { _ = unix.Close(parentFD) }()

	fd, err := unix.Openat(parentFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrLaunchBinaryUntrusted, fmt.Sprintf("open launch binary %q: %v", binaryPath, err), "")
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return pluginsdk.NewPluginError(pluginsdk.ErrLaunchBinaryUntrusted, fmt.Sprintf("fstat launch binary: %v", err), "")
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return pluginsdk.NewPluginError(pluginsdk.ErrLaunchBinaryUntrusted, "launch binary is not a regular file", "")
	}
	euid := uint32(os.Geteuid())
	if st.Uid != 0 && st.Uid != euid {
		return pluginsdk.NewPluginError(pluginsdk.ErrLaunchBinaryUntrusted, fmt.Sprintf("launch binary owned by untrusted uid %d", st.Uid), "")
	}
	if (st.Mode&0o022) != 0 || (st.Mode&(unix.S_ISUID|unix.S_ISGID)) != 0 || (st.Mode&0o100) == 0 {
		return pluginsdk.NewPluginError(pluginsdk.ErrLaunchBinaryUntrusted, fmt.Sprintf("launch binary has untrusted mode %#o", st.Mode&0o7777), "")
	}
	return nil
}

func openOrCreateStagingDir(curatorHome string) (string, int, error) {
	var stageDir string
	if strings.TrimSpace(curatorHome) != "" {
		stageDir = filepath.Join(filepath.Clean(curatorHome), ".plugin-exec")
	} else {
		stageDir = filepath.Join(os.TempDir(), fmt.Sprintf("curator-plug-%d", os.Geteuid()))
	}
	if err := os.MkdirAll(filepath.Dir(stageDir), 0o700); err != nil {
		return "", -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("prepare staging parent: %v", err), "")
	}
	if err := os.Mkdir(stageDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("create staging dir: %v", err), "")
	}
	parentFD, base, err := openParentDirWalk(stageDir, false)
	if err != nil {
		return "", -1, err
	}
	defer func() { _ = unix.Close(parentFD) }()

	fd, err := unix.Openat(parentFD, base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("open staging dir: %v", err), "")
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return "", -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginPathUntrusted, fmt.Sprintf("fstat staging dir: %v", err), "")
	}
	if st.Uid != uint32(os.Geteuid()) || (st.Mode&0o077) != 0 {
		_ = unix.Close(fd)
		return "", -1, pluginsdk.NewPluginError(pluginsdk.ErrPluginPermissionsUntrust, fmt.Sprintf("staging dir %q must be 0700 owned by current uid", stageDir), "")
	}
	return stageDir, fd, nil
}

func sweepStaleStagedBinaries(stageDirFD int, stageDir string) {
	entries, err := os.ReadDir(stageDir)
	if err != nil {
		return
	}
	now := time.Now()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "exec-") || !strings.HasSuffix(name, ".bin") {
			continue
		}
		rest := strings.TrimPrefix(name, "exec-")
		pidStr, _, ok := strings.Cut(rest, "-")
		if !ok {
			continue
		}
		pid, perr := strconv.Atoi(pidStr)
		if perr != nil || pid <= 0 {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(stageDirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
			continue
		}
		dead := errors.Is(unix.Kill(pid, 0), unix.ESRCH)
		old := now.Sub(statMtime(&st)) > 60*time.Second
		if pid != os.Getpid() && dead && old {
			_ = unix.Unlinkat(stageDirFD, name, 0)
		}
	}
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}
