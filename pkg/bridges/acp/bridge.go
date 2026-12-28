// Package acp provides declarative acp/v1 StructuredAdapter descriptor
// builders and validators for external harness plugins (SPEC-005 CR-HPLUG-005).
//
// Live ACP session execution remains owned by curator-host once an approved
// host consumer lands; this package intentionally avoids duplicating session
// drivers or JSON-RPC transport loops.
package acp

import (
	"slices"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

// DefaultCapabilities returns the baseline ACP v1 capability set advertised by
// compliant external harnesses.
func DefaultCapabilities() []string {
	return []string{"streaming", "tools", "structured_events"}
}

// AdapterConfig describes how a host can spawn an external harness's ACP stdio mode.
type AdapterConfig struct {
	Argv         []string
	Capabilities []string
}

// BuildAdapter constructs and validates a closed acp/v1 StructuredAdapter descriptor.
func BuildAdapter(cfg AdapterConfig) (*pluginsdk.StructuredAdapter, error) {
	caps := cfg.Capabilities
	if len(caps) == 0 {
		caps = DefaultCapabilities()
	} else {
		caps = slices.Clone(caps)
	}
	sa := &pluginsdk.StructuredAdapter{
		Protocol:     pluginsdk.ACPProtocolV1,
		Argv:         slices.Clone(cfg.Argv),
		Capabilities: caps,
	}
	if err := pluginsdk.ValidateStructuredAdapter(sa); err != nil {
		return nil, err
	}
	return sa, nil
}

// ValidateAdapter verifies an acp/v1 StructuredAdapter descriptor.
func ValidateAdapter(sa *pluginsdk.StructuredAdapter) error {
	return pluginsdk.ValidateStructuredAdapter(sa)
}
