package extplugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/curator-runtime-go/pkg/pluginsdk"
)

type cancelAfterFirstRead struct {
	cancel context.CancelFunc
	reads  int
}

func (r *cancelAfterFirstRead) Read(p []byte) (int, error) {
	if r.reads == 0 {
		r.reads++
		for i := range p {
			p[i] = 'x'
		}
		r.cancel()
		return len(p), nil
	}
	return 0, io.EOF
}

func TestProductionTwoLayerParseMergeAliasLocksAndUnicodeGolden(t *testing.T) {
	const wantGoldenSHA = "d153703d1a5262e6bddc0e19a2a0776351f89c6573599062770e8a7aef3915d4"
	const wantUnicodeSHA = "b48b7c31ff05e82b0777d38f82796226377e8e7f600451f6c001eed273c215b9"
	const wantU2028BigSHA = "f637466c34ede9fc6ca8d106ba649fde8df766f8aeea8872926ff4af64e116f5"

	userRaw := []byte(`{"schema_version":12,"skills_root":"skills","projects":{},"plugins":{"vendors":{"acme-proxy":{"binary":"/opt/plugins/acme","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","allowed_harnesses":["claude","codex_cli"],"allowed_auth_env":["ACME_KEY"]}},"bindings":{"codex_cli":{"default_vendor":"acme-proxy"},"claude-code":{"model_vendors":{"acme-claude":"acme-proxy"}}}}}`)

	// Exercise BOTH mixed-spelling system lock directions through production parseConfigLayerPlugins + mergePluginsConfig!
	cases := []struct {
		name   string
		sysRaw string
	}{
		{
			name:   "alias_binding_canonical_lock",
			sysRaw: `{"schema_version":12,"plugins":{"vendors":{"sys-vendor":{"binary":"/opt/sys/v","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","allowed_harnesses":["codex","claude-code"],"allowed_auth_env":["Z_KEY","A_KEY"]}},"bindings":{"codex":{"default_vendor":"sys-vendor"}}},"locked":["plugins.bindings.codex_cli"]}`,
		},
		{
			name:   "canonical_binding_alias_lock",
			sysRaw: `{"schema_version":12,"plugins":{"vendors":{"sys-vendor":{"binary":"/opt/sys/v","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","allowed_harnesses":["codex","claude-code"],"allowed_auth_env":["Z_KEY","A_KEY"]}},"bindings":{"codex_cli":{"default_vendor":"sys-vendor"}}},"locked":["plugins.bindings.codex"]}`,
		},
	}

	userCfg, _, err := parseConfigLayerPlugins(userRaw, "/home/u/.curator/config.json", false)
	if err != nil {
		t.Fatalf("parse user layer: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sysCfg, sysLocks, err := parseConfigLayerPlugins([]byte(tc.sysRaw), "/etc/curator/config.json", true)
			if err != nil {
				t.Fatalf("parse sys layer: %v", err)
			}
			merged := mergePluginsConfig(sysCfg, userCfg, sysLocks)
			if err := ValidateEffectivePlugins(&merged); err != nil {
				t.Fatalf("validate effective: %v", err)
			}
			if got := merged.Bindings["codex_cli"].DefaultVendor; got != "sys-vendor" {
				t.Fatalf("locked system binding overridden by user: got %q, want sys-vendor", got)
			}
			gotSHA, err := CanonicalPluginsSHA256(&merged)
			if err != nil {
				t.Fatalf("CanonicalPluginsSHA256: %v", err)
			}
			if gotSHA != wantGoldenSHA {
				t.Fatalf("two-layer canonical digest mismatch: got %s, want %s", gotSHA, wantGoldenSHA)
			}
		})
	}

	// Negative parity fixtures for Go system plugin locks (P1-2): duplicate aliased locks, raw whitespace/uppercase, dangling targets, unknown keys.
	for name, badSys := range map[string]string{
		"dup_aliased_locks":  `{"schema_version":12,"plugins":{"bindings":{"codex_cli":{"default_vendor":"openai"}}},"locked":["plugins.bindings.codex","plugins.bindings.codex_cli"]}`,
		"leading_space_lock": `{"schema_version":12,"plugins":{"bindings":{"codex_cli":{"default_vendor":"openai"}}},"locked":["plugins.bindings. codex"]}`,
		"trailing_space":     `{"schema_version":12,"plugins":{"bindings":{"codex_cli":{"default_vendor":"openai"}}},"locked":["plugins.bindings.codex "]}`,
		"uppercase_lock":     `{"schema_version":12,"plugins":{"bindings":{"codex_cli":{"default_vendor":"openai"}}},"locked":["plugins.bindings.CODEX"]}`,
		"dangling_binding":   `{"schema_version":12,"plugins":{"bindings":{}},"locked":["plugins.bindings.codex_cli"]}`,
		"dangling_vendor":    `{"schema_version":12,"plugins":{"vendors":{}},"locked":["plugins.vendors.ghost-vendor"]}`,
		"absent_plugins":     `{"schema_version":12,"locked":["plugins.bindings.codex_cli"]}`,
		"unsupported_lock":   `{"schema_version":12,"plugins":{},"locked":["plugins.bogus"]}`,
	} {
		if _, _, err := parseConfigLayerPlugins([]byte(badSys), "/etc/curator/config.json", true); err == nil {
			t.Fatalf("%s: expected invalid system plugin lock to fail closed", name)
		}
	}

	// Negative control: without the system lock, user override wins and digest diverges!
	sysNoLockRaw := []byte(`{"schema_version":12,"plugins":{"vendors":{"sys-vendor":{"binary":"/opt/sys/v","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","allowed_harnesses":["codex","claude-code"],"allowed_auth_env":["Z_KEY","A_KEY"]}},"bindings":{"codex_cli":{"default_vendor":"sys-vendor"}}}}`)
	sysNoLock, noLocks, err := parseConfigLayerPlugins(sysNoLockRaw, "/etc/curator/config.json", true)
	if err != nil {
		t.Fatalf("parse unlocked sys layer: %v", err)
	}
	unlockedMerged := mergePluginsConfig(sysNoLock, userCfg, noLocks)
	if got := unlockedMerged.Bindings["codex_cli"].DefaultVendor; got != "acme-proxy" {
		t.Fatalf("expected unlocked user override acme-proxy, got %q", got)
	}
	if sha, err := CanonicalPluginsSHA256(&unlockedMerged); err != nil || sha == wantGoldenSHA {
		t.Fatalf("expected unlocked digest to diverge from locked golden, got sha=%s err=%v", sha, err)
	}

	// Shared cross-language Unicode golden digests (P0-2 & P1-1: U+2028/U+2029, literal \\u2028, HTML chars, 1400xU+2028 size admission).
	unicodeRaw := []byte("{\"schema_version\":12,\"plugins\":{\"vendors\":{\"acme-proxy\":{\"binary\":\"/opt/plugins/acme\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"config\":{\"html\":\"<tag>&\\\"quote\\\"\",\"label\":\"a\u2028b\u2029\\\\u2028c\"}}}}}")
	uCfg, _, err := parseConfigLayerPlugins(unicodeRaw, "/home/u/.curator/config.json", false)
	if err != nil {
		t.Fatalf("parse unicode layer: %v", err)
	}
	uSHA, err := CanonicalPluginsSHA256(&uCfg)
	if err != nil {
		t.Fatalf("CanonicalPluginsSHA256(unicode): %v", err)
	}
	if uSHA != wantUnicodeSHA {
		t.Fatalf("cross-language unicode digest mismatch: got %s, want %s", uSHA, wantUnicodeSHA)
	}
	bigU2028Raw := []byte(fmt.Sprintf(`{"schema_version":12,"plugins":{"vendors":{"acme-proxy":{"binary":"/opt/plugins/acme","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","config":{"label":"%s"}}}}}`, strings.Repeat("\u2028", 1400)))
	bigCfg, _, err := parseConfigLayerPlugins(bigU2028Raw, "/home/u/.curator/config.json", false)
	if err != nil {
		t.Fatalf("parse 1400xU+2028 config (4212 canonical bytes <= 8192): %v", err)
	}
	bigSHA, err := CanonicalPluginsSHA256(&bigCfg)
	if err != nil || bigSHA != wantU2028BigSHA {
		t.Fatalf("1400xU+2028 digest mismatch: got %s err=%v, want %s", bigSHA, err, wantU2028BigSHA)
	}

	// Valid large "ui" object (16,400 numeric entries, ~32.8 KiB) MUST load in disk config parsing
	// while subprocess DecodeStrictJSON still enforces the 16,384-token frame cap (P1-11).
	var uiBuf strings.Builder
	uiBuf.WriteString(`{"schema_version":12,"ui":{"nums":[`)
	for i := 0; i < 16400; i++ {
		if i > 0 {
			uiBuf.WriteByte(',')
		}
		uiBuf.WriteByte('1')
	}
	uiBuf.WriteString(`]}}`)
	uiRaw := []byte(uiBuf.String())
	if _, _, err := parseConfigLayerPlugins(uiRaw, "/home/u/.curator/config.json", false); err != nil {
		t.Fatalf("disk config with 16,400-element ui array should load cleanly: %v", err)
	}
	var frameObj map[string]any
	if err := pluginsdk.DecodeStrictJSON(uiRaw, maxConfigFileBytes, &frameObj); err == nil {
		t.Fatalf("subprocess DecodeStrictJSON must still reject >16,384 tokens")
	}

	// Mid-copy staging cancellation check (P1-7).
	ctx, cancel := context.WithCancel(context.Background())
	var sink bytes.Buffer
	if _, err := copyWithContext(ctx, &sink, &cancelAfterFirstRead{cancel: cancel}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from mid-copy cancellation, got %v", err)
	}

	// Post-pipe / pre-cmd.Start() cancellation check (P1-6): never spawns process!
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	home := filepath.Join(dir, "curator-home")
	_ = os.MkdirAll(home, 0o700)
	sentinel := filepath.Join(dir, "prep-cancel-spawned.flag")
	script := fmt.Sprintf("#!/bin/sh\ntouch %q\nprintf '{}\\n'\n", sentinel)
	bin := filepath.Join(dir, "prep-bin")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatalf("write prep-bin: %v", err)
	}
	sum := sha256.Sum256([]byte(script))
	prepCtx, prepCancel := context.WithCancel(context.Background())
	testBeforeStart = func() { prepCancel() }
	defer func() { testBeforeStart = nil }()
	err = invokeSubprocess(prepCtx, home, bin, hex.EncodeToString(sum[:]), 5*time.Second, pluginsdk.VendorProtocolV1, "manifest", map[string]any{}, nil, pluginsdk.ValidVendorErrorCode, nil)
	if pe, ok := AsPluginError(err); !ok || pe.Code != pluginsdk.ErrPluginTimeout {
		t.Fatalf("expected %s on post-pipe pre-Start cancellation, got %v", pluginsdk.ErrPluginTimeout, err)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("process must never spawn when cancelled immediately before cmd.Start()")
	}
}
