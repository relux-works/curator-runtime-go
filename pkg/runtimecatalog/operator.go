package runtimecatalog

import (
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/relux-works/curator-runtime-go/internal/launchenv"
)

const (
	maxCatalogBytes      = 1 << 20
	legacyCatalogSubject = "legacy_haligward_catalog_present"
	legacyConfigSubject  = "legacy_haligward_config_present"
	legacyRuntimesFile   = "runtimes.toml"
	legacyEnginesFile    = "engines.toml"
)

// ResolveOperatorConfigDir uses only the launch environment's effective HOME.
// Whitespace in a directory name is significant.
func ResolveOperatorConfigDir(env []string) (dir string, home string, ok bool) {
	home, ok = launchenv.LookupEffective(env, "HOME")
	if !ok || home == "" {
		return "", "", false
	}
	return filepath.Join(home, ".curator"), home, true
}

// CheckNoLegacyCatalog refuses any legacy directory entry under ~/.haligward/
// (catalog.toml, runtimes.toml, engines.toml), including a broken symlink.
// Their targets and contents are never read.
func CheckNoLegacyCatalog(env []string) error {
	_, home, ok := ResolveOperatorConfigDir(env)
	if !ok {
		return nil
	}
	checks := []struct {
		file    string
		subject string
	}{
		{file: CatalogFile, subject: legacyCatalogSubject},
		{file: legacyRuntimesFile, subject: legacyConfigSubject},
		{file: legacyEnginesFile, subject: legacyConfigSubject},
	}
	for _, c := range checks {
		_, err := os.Lstat(filepath.Join(home, ".haligward", c.file))
		switch {
		case err == nil:
			return refuse(RefusalConflicting, c.file, c.subject)
		case os.IsNotExist(err):
			continue
		default:
			return refuse(RefusalReadFailed, c.file, "")
		}
	}
	return nil
}

// LoadOperatorModelCatalog checks migration even when no new catalog exists.
func LoadOperatorModelCatalog(env []string) (ModelCatalog, error) {
	if err := CheckNoLegacyCatalog(env); err != nil {
		return ModelCatalog{}, err
	}
	dir, _, ok := ResolveOperatorConfigDir(env)
	if !ok {
		return ModelCatalog{}, nil
	}
	return LoadModelCatalog(dir)
}

// Open without following the leaf or blocking on a FIFO. Check and read the
// same descriptor, limiting the read even if the file grows after Stat.
func readStrictOptionalRegularFile(path string, maxBytes int64) ([]byte, bool, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, refuse(RefusalReadFailed, path, "")
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, false, refuse(RefusalReadFailed, path, "")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false, refuse(RefusalReadFailed, path, "")
	}
	return data, true, nil
}
