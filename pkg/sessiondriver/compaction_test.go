package sessiondriver

import "testing"

func TestQualifyCompactionTruthTable(t *testing.T) {
	// 1. Positive built-in interactive native PTY -> native_slash
	got := QualifyCompaction(CompactionQualificationInput{
		Harness:             "antigravity",
		VerifiedRelease:     "1.5.21",
		Mode:                "interactive",
		Backend:             "native",
		InteractiveDelivery: "auto",
		ApprovedAdapterID:   "antigravity.native-slash.v1",
	})
	if got.Action != CompactionNativeSlash || got.AdapterID != "antigravity.native-slash.v1" || got.VerifiedRelease != "1.5.21" || got.Reason != "" {
		t.Fatalf("built-in interactive native qualification = %+v", got)
	}

	// 2. Positive external interactive plugin advertising capability + full trusted tuple -> native_slash
	got = QualifyCompaction(CompactionQualificationInput{
		Harness:                     "example-cli",
		VerifiedRelease:             "2.3.0",
		Mode:                        "interactive",
		Backend:                     "native",
		ApprovedAdapterID:           "example-cli.native-slash.v1",
		ExternalPlugin:              true,
		PluginAdvertisesNativeSlash: true,
	})
	if got.Action != CompactionNativeSlash || got.AdapterID != "example-cli.native-slash.v1" || got.VerifiedRelease != "2.3.0" {
		t.Fatalf("external interactive native qualification = %+v", got)
	}

	// 3. Positive built-in headless managed runner -> session_rotate (also covers vendor semver/prerelease+build release grammar)
	got = QualifyCompaction(CompactionQualificationInput{
		Harness:               "codex_cli",
		VerifiedRelease:       "v0.179.0-rc.1+build.4",
		Mode:                  "headless",
		Backend:               "",
		ApprovedAdapterID:     "managed-headless.rotate.v1",
		ManagedHeadlessRunner: true,
	})
	if got.Action != CompactionSessionRotate || got.AdapterID != "managed-headless.rotate.v1" || got.VerifiedRelease != "v0.179.0-rc.1+build.4" {
		t.Fatalf("built-in headless qualification = %+v", got)
	}

	// 4. Fail-closed negative cases: every missing/unsafe/unqualified gate MUST yield unsupported.
	negatives := map[string]CompactionQualificationInput{
		"headless_with_wait_only_delivery": {
			Harness:               "codex_cli",
			VerifiedRelease:       "0.179.0",
			Mode:                  "headless",
			InteractiveDelivery:   "wait_only",
			ApprovedAdapterID:     "managed-headless.rotate.v1",
			ManagedHeadlessRunner: true,
		},
		"headless_with_auto_delivery": {
			Harness:               "codex_cli",
			VerifiedRelease:       "0.179.0",
			Mode:                  "headless",
			InteractiveDelivery:   "auto",
			ApprovedAdapterID:     "managed-headless.rotate.v1",
			ManagedHeadlessRunner: true,
		},
		"raw_slash_in_verified_release": {
			Harness:           "antigravity",
			VerifiedRelease:   "/compact",
			Mode:              "interactive",
			Backend:           "native",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"slash_mid_verified_release": {
			Harness:           "antigravity",
			VerifiedRelease:   "1.0/compact",
			Mode:              "interactive",
			Backend:           "native",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"dash_prefix_verified_release": {
			Harness:           "antigravity",
			VerifiedRelease:   "-1.0.0",
			Mode:              "interactive",
			Backend:           "native",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"dotdot_verified_release": {
			Harness:           "antigravity",
			VerifiedRelease:   "1.0..2",
			Mode:              "interactive",
			Backend:           "native",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"external_token_only_no_adapter": {
			Harness:                     "example-cli",
			VerifiedRelease:             "2.3.0",
			Mode:                        "interactive",
			Backend:                     "native",
			ExternalPlugin:              true,
			PluginAdvertisesNativeSlash: true,
		},
		"external_without_token": {
			Harness:                     "example-cli",
			VerifiedRelease:             "2.3.0",
			Mode:                        "interactive",
			Backend:                     "native",
			ApprovedAdapterID:           "example-cli.native-slash.v1",
			ExternalPlugin:              true,
			PluginAdvertisesNativeSlash: false,
		},
		"external_headless_forbidden": {
			Harness:                     "example-cli",
			VerifiedRelease:             "2.3.0",
			Mode:                        "headless",
			ApprovedAdapterID:           "managed-headless.rotate.v1",
			ManagedHeadlessRunner:       true,
			ExternalPlugin:              true,
			PluginAdvertisesNativeSlash: true,
		},
		"tmux_backend_forbidden": {
			Harness:           "antigravity",
			VerifiedRelease:   "1.5.21",
			Mode:              "interactive",
			Backend:           "tmux",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"acp_backend_forbidden": {
			Harness:           "antigravity",
			VerifiedRelease:   "1.5.21",
			Mode:              "interactive",
			Backend:           "acp",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"empty_backend_interactive": {
			Harness:           "antigravity",
			VerifiedRelease:   "1.5.21",
			Mode:              "interactive",
			Backend:           "",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"wait_only_delivery_forbidden": {
			Harness:             "antigravity",
			VerifiedRelease:     "1.5.21",
			Mode:                "interactive",
			Backend:             "native",
			InteractiveDelivery: "wait_only",
			ApprovedAdapterID:   "antigravity.native-slash.v1",
		},
		"schematic_release_forbidden": {
			Harness:           "antigravity",
			VerifiedRelease:   "schematic",
			Mode:              "interactive",
			Backend:           "native",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"schematic_upper_release_forbidden": {
			Harness:           "antigravity",
			VerifiedRelease:   "Schematic",
			Mode:              "interactive",
			Backend:           "native",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"missing_release": {
			Harness:           "antigravity",
			Mode:              "interactive",
			Backend:           "native",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"raw_slash_in_adapter_id": {
			Harness:           "antigravity",
			VerifiedRelease:   "1.5.21",
			Mode:              "interactive",
			Backend:           "native",
			ApprovedAdapterID: "/compact",
		},
		"headless_unmanaged_runner": {
			Harness:               "codex_cli",
			VerifiedRelease:       "0.179.0",
			Mode:                  "headless",
			ApprovedAdapterID:     "managed-headless.rotate.v1",
			ManagedHeadlessRunner: false,
		},
		"headless_with_backend": {
			Harness:               "codex_cli",
			VerifiedRelease:       "0.179.0",
			Mode:                  "headless",
			Backend:               "native",
			ApprovedAdapterID:     "managed-headless.rotate.v1",
			ManagedHeadlessRunner: true,
		},
		"empty_mode": {
			Harness:           "antigravity",
			VerifiedRelease:   "1.5.21",
			Mode:              "",
			Backend:           "native",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
		"invalid_harness": {
			Harness:           "../escape",
			VerifiedRelease:   "1.5.21",
			Mode:              "interactive",
			Backend:           "native",
			ApprovedAdapterID: "antigravity.native-slash.v1",
		},
	}
	for name, tc := range negatives {
		res := QualifyCompaction(tc)
		if res.Action != CompactionUnsupported || res.Reason != CompactionUnsupportedReason || res.AdapterID != "" || res.VerifiedRelease != "" {
			t.Errorf("%s: expected fail-closed unsupported, got %+v", name, res)
		}
	}
}
