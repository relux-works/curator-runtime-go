package extplugin

import (
	"strings"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
	"github.com/relux-works/curator-runtime-go/pkg/sessiondriver"
)

// QualifyHarnessCompaction resolves the closed context compaction descriptor
// for a built-in harness or registered external harness plugin (ADR-010 Layer 1).
//
// Security invariants:
//   - External v1 harness plugins are strictly interactive-only (`native_slash`
//     at most; headless and non-native backends always fail closed).
//   - Advertising `context_compaction.native_slash.v1` alone grants ZERO
//     execution authority: an enabled registered plugin entry, validated
//     manifest, verified non-schematic release, native PTY backend,
//     non-wait_only delivery, and an operator-approved adapter ID are all
//     independently required.
func (r *EffectiveRegistry) QualifyHarnessCompaction(
	harnessID string,
	manifest *pluginsdk.HarnessManifestResult,
	verifiedRelease string,
	mode string,
	backend string,
	interactiveDelivery string,
	approvedAdapterID string,
	managedHeadlessRunner bool,
) sessiondriver.CompactionDescriptor {
	rawHarness := strings.TrimSpace(harnessID)
	if rawHarness == "" {
		return sessiondriver.CompactionDescriptor{
			Action: sessiondriver.CompactionUnsupported,
			Reason: sessiondriver.CompactionUnsupportedReason,
		}
	}
	if IsBuiltInHarness(rawHarness) {
		return sessiondriver.QualifyCompaction(sessiondriver.CompactionQualificationInput{
			Harness:               CanonicalHarnessKey(rawHarness),
			VerifiedRelease:       verifiedRelease,
			Mode:                  mode,
			Backend:               backend,
			InteractiveDelivery:   interactiveDelivery,
			ApprovedAdapterID:     approvedAdapterID,
			ManagedHeadlessRunner: managedHeadlessRunner,
			ExternalPlugin:        false,
		})
	}
	if r == nil {
		return sessiondriver.CompactionDescriptor{
			Action: sessiondriver.CompactionUnsupported,
			Reason: sessiondriver.CompactionUnsupportedReason,
		}
	}
	entry, ok := r.Plugins.Harnesses[rawHarness]
	if !ok || !entry.IsEnabled() {
		return sessiondriver.CompactionDescriptor{
			Action: sessiondriver.CompactionUnsupported,
			Reason: sessiondriver.CompactionUnsupportedReason,
		}
	}
	if manifest == nil || pluginsdk.ValidateHarnessManifest(manifest, rawHarness) != nil {
		return sessiondriver.CompactionDescriptor{
			Action: sessiondriver.CompactionUnsupported,
			Reason: sessiondriver.CompactionUnsupportedReason,
		}
	}
	return sessiondriver.QualifyCompaction(sessiondriver.CompactionQualificationInput{
		Harness:                     rawHarness,
		VerifiedRelease:             verifiedRelease,
		Mode:                        mode,
		Backend:                     backend,
		InteractiveDelivery:         interactiveDelivery,
		ApprovedAdapterID:           approvedAdapterID,
		ManagedHeadlessRunner:       false,
		ExternalPlugin:              true,
		PluginAdvertisesNativeSlash: pluginsdk.HasCapability(manifest.Capabilities, pluginsdk.CapabilityContextCompactionNativeSlashV1),
	})
}
