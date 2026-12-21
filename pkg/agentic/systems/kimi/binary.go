package kimi

import "github.com/relux-works/curator-runtime-go/internal/launchenv"

func resolveBinary(env []string) (string, error) {
	return launchenv.LookPath(env, executableName)
}
