package pi

import "github.com/relux-works/curator-runtime-go/pkg/agentic"

func stdin(agentic.LaunchRequest) (agentic.StdinPayload, error) {
	return agentic.StdinPayload{}, nil
}
