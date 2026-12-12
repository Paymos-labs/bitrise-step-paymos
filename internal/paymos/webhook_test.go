package paymos

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWebhookMultiSecretAndDualV1Rotation(t *testing.T) {
	const (
		oldSecret = "whsec_old_rotation_secret"
		newSecret = "whsec_new_rotation_secret"
		ts        = int64(1700000000)
		body      = `{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot_1"}}`
	)

	sigOld, err := ComputeWebhookV1Signature(oldSecret, ts, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	sigNew, err := ComputeWebhookV1Signature(newSecret, ts, []byte(body))
	if err != nil {
		t.Fatal(err)
	}

	secrets, err := ParseWebhookSecrets(newSecret + "," + oldSecret)
	if err != nil {
		t.Fatalf("ParseWebhookSecrets: %v", err)
	}
	if len(secrets) != 2 {
		t.Fatalf("expected 2 secrets, got %d", len(secrets))
	}

	// Single header signed by previous secret succeeds against comma-separated secrets.
	res, err := VerifyWebhook(WebhookVerificationOptions{
		RawBody:          []byte(body),
		SignatureHeader:  fmt.Sprintf("t=%d,v1=%s", ts, sigOld),
		Secrets:          secrets,
		ToleranceSeconds: 300,
		Now:              time.Unix(ts+300, 0), // exact boundary
	})
	if err != nil {
		t.Fatalf("expected rotation verification to succeed at exact boundary: %v", err)
	}
	if res.EventID != "evt_rot_1" || res.SkewSeconds != 300 {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Dual-v1 header with forward-compatible v2 segment succeeds.
	dualHeader := fmt.Sprintf("t=%d,v1=%s,v1=%s,v2=deadbeef", ts, strings.Repeat("a", 64), sigNew)
	if _, err := VerifyWebhook(WebhookVerificationOptions{
		RawBody:          []byte(body),
		SignatureHeader:  dualHeader,
		Secrets:          [][]byte{[]byte(newSecret)},
		ToleranceSeconds: 300,
		Now:              time.Unix(ts-300, 0), // exact future boundary
	}); err != nil {
		t.Fatalf("dual-v1 with future v2 failed: %v", err)
	}

	// Skew 1 second past tolerance fails (both past and future).
	for _, nowUnix := range []int64{ts + 301, ts - 301} {
		if _, err := VerifyWebhook(WebhookVerificationOptions{
			RawBody:          []byte(body),
			SignatureHeader:  fmt.Sprintf("t=%d,v1=%s", ts, sigNew),
			Secrets:          [][]byte{[]byte(newSecret)},
			ToleranceSeconds: 300,
			Now:              time.Unix(nowUnix, 0),
		}); err == nil {
			t.Fatalf("expected replay rejection for now=%d", nowUnix)
		}
	}
}

func TestWebhookAll18CanonicalEventsAccepted(t *testing.T) {
	const (
		secret = "whsec_canonical_18"
		ts     = int64(1700000000)
	)
	cases := []struct {
		eventType string
		dataJSON  string
	}{
		{"invoice.awaiting_payment", `{"invoice_id":"inv_1"}`},
		{"invoice.confirming", `{"invoice_id":"inv_1"}`},
		{"invoice.underpaid_waiting", `{"invoice_id":"inv_1"}`},
		{"invoice.paid", `{"invoice_id":"inv_1"}`},
		{"invoice.paid_over", `{"invoice_id":"inv_1"}`},
		{"invoice.underpaid", `{"invoice_id":"inv_1"}`},
		{"invoice.expired", `{"invoice_id":"inv_1"}`},
		{"invoice.cancelled", `{"invoice_id":"inv_1"}`},
		{"invoice.paid_late", `{"invoice_id":"inv_1"}`},
		{"withdrawal.created", `{"withdrawal_id":"wdr_1"}`},
		{"withdrawal.processing", `{"withdrawal_id":"wdr_1"}`},
		{"withdrawal.completed", `{"withdrawal_id":"wdr_1"}`},
		{"withdrawal.failed", `{"withdrawal_id":"wdr_1"}`},
		{"withdrawal.cancelled", `{"withdrawal_id":"wdr_1"}`},
		{"withdrawal.completion_rewound", `{"withdrawal_id":"wdr_1"}`},
		{"payment_channel.deposit.confirming", `{"id":"pcd_1"}`},
		{"payment_channel.deposit.reorged", `{"id":"pcd_1"}`},
		{"payment_channel.deposit.confirmed", `{"id":"pcd_1"}`},
	}

	for _, tc := range cases {
		body := []byte(fmt.Sprintf(
			`{"event_id":"evt_1","event_type":%q,"version":1,"occurred_at":1700000000,"data":%s}`,
			tc.eventType, tc.dataJSON,
		))
		sig, err := ComputeWebhookV1Signature(secret, ts, body)
		if err != nil {
			t.Fatal(err)
		}
		res, err := VerifyWebhook(WebhookVerificationOptions{
			RawBody:          body,
			SignatureHeader:  fmt.Sprintf("t=%d,v1=%s", ts, sig),
			Secrets:          [][]byte{[]byte(secret)},
			ToleranceSeconds: 300,
			Now:              time.Unix(ts, 0),
		})
		if err != nil {
			t.Fatalf("canonical event %s rejected: %v", tc.eventType, err)
		}
		if res.EventType != tc.eventType {
			t.Fatalf("event_type = %q, want %q", res.EventType, tc.eventType)
		}
	}
}

func TestWebhookMalformedHeadersAndJSONGuards(t *testing.T) {
	const (
		secret = "whsec_guard_secret"
		ts     = int64(1700000000)
	)
	validBody := []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}`)
	validSig, _ := ComputeWebhookV1Signature(secret, ts, validBody)

	badHeaders := []string{
		"",
		"t=1700000000",
		"v1=" + validSig,
		"t=01700000000,v1=" + validSig,
		"t=-1700000000,v1=" + validSig,
		"t=1700000000,t=1700000000,v1=" + validSig,
		"t=1700000000,v1=" + strings.ToUpper(validSig),
		"t=1700000000,v1=abcd",
		"t=1700000000,v1=" + validSig + "\r\nX-Injected: 1",
		"t=1700000000,v1=" + validSig + ",unknown=1234",
		"t=1700000000,v1=" + validSig + ",",
		"t=1700000000,v1=" + validSig + ",v0=abcd",
		"t=1700000000,v1=" + validSig + ",v2=abc", // odd hex
	}
	for _, h := range badHeaders {
		if _, err := ParseWebhookSignatureHeader(h); err == nil {
			t.Errorf("expected ParseWebhookSignatureHeader to reject %q", h)
		}
	}

	// Reject malformed/dangerous JSON payloads even with a valid HMAC signature!
	deepJSON := strings.Repeat(`{"a":`, 35) + `1` + strings.Repeat(`}`, 35)
	badBodies := []struct {
		name string
		body []byte
	}{
		{"utf8_bom", append([]byte{0xef, 0xbb, 0xbf}, validBody...)},
		{"invalid_utf8", []byte{0xff, 0xfe, '{', '}'}},
		{"deep_nesting", []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","nested":` + deepJSON + `}}`)},
		{"duplicate_key", []byte(`{"event_id":"evt_1","event_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}`)},
		{"proto_pollution", []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","__proto__":{"admin":true}}}`)},
		{"constructor_key", []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","constructor":{}}}`)},
		{"trailing_garbage", append(append([]byte{}, validBody...), []byte(`{"extra":1}`)...)},
		{"unknown_event", []byte(`{"event_id":"evt_1","event_type":"invoice.bogus","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}`)},
		{"missing_invoice_id", []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`)},
		{"float_version", []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1.5,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}`)},
		{"array_root", []byte(`[1,2,3]`)},
		{"lone_high_surrogate", []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","note":"\uD800"}}`)},
		{"lone_low_surrogate", []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","note":"\uDC00"}}`)},
		{"reversed_surrogate_pair", []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","note":"\uDC00\uD800"}}`)},
		{"malformed_unicode_escape", []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","note":"\u12G4"}}`)},
		{"unmatched_closing_brace", []byte(`}{`)},
	}

	for _, tc := range badBodies {
		t.Run(tc.name, func(t *testing.T) {
			sig, err := ComputeWebhookV1Signature(secret, ts, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyWebhook(WebhookVerificationOptions{
				RawBody:          tc.body,
				SignatureHeader:  fmt.Sprintf("t=%d,v1=%s", ts, sig),
				Secrets:          [][]byte{[]byte(secret)},
				ToleranceSeconds: 300,
				Now:              time.Unix(ts, 0),
			}); err == nil {
				t.Fatalf("expected VerifyWebhook to reject %s", tc.name)
			}
		})
	}
}

func TestParseWebhookSecretsRejectsInvalidAndAPIKeys(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"whsec_",
		"whsec_live_",
		"whsec_test_",
		" whsec_abc",
		"whsec_abc\n",
		"pk_test_123",
		"pk_live_123",
		"pk_custom123",
		"sk_test_123",
		"sk_live_123",
		"sk_custom123",
		"rk_live_123",
		"rk_custom123",
		"rs_test_123",
		"rs_custom123",
		"whsec_1",
		"short77",
		"whsec_a,,whsec_b",
	}
	for _, s := range bad {
		if _, err := ParseWebhookSecrets(s); err == nil {
			t.Errorf("expected ParseWebhookSecrets to reject %q", s)
		}
	}
}

func TestReadWebhookPayloadFileSecurity(t *testing.T) {
	dir := t.TempDir()
	goodFile := filepath.Join(dir, "event.json")
	if err := os.WriteFile(goodFile, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	data, err := ReadWebhookPayloadFile(goodFile, MaxWebhookBodyBytes)
	if err != nil || string(data) != `{"ok":true}` {
		t.Fatalf("expected regular file read to succeed, got %q, %v", string(data), err)
	}

	// Reject NUL byte.
	if _, err := ReadWebhookPayloadFile(goodFile+"\x00.json", MaxWebhookBodyBytes); err == nil {
		t.Error("expected NUL byte in path to be rejected")
	}

	// Reject path traversal.
	if _, err := ReadWebhookPayloadFile(filepath.Join(dir, "..", "event.json"), MaxWebhookBodyBytes); err == nil {
		t.Error("expected path traversal '..' to be rejected")
	}
	if _, err := ReadWebhookPayloadFile(`..\secret.json`, MaxWebhookBodyBytes); err == nil {
		t.Error("expected backslash path traversal '..' to be rejected")
	}

	// Reject directory.
	if _, err := ReadWebhookPayloadFile(dir, MaxWebhookBodyBytes); err == nil {
		t.Error("expected directory to be rejected")
	}

	// Reject empty file.
	emptyFile := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadWebhookPayloadFile(emptyFile, MaxWebhookBodyBytes); err == nil {
		t.Error("expected empty file to be rejected")
	}

	// Reject oversized file.
	bigFile := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigFile, make([]byte, 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadWebhookPayloadFile(bigFile, 64); err == nil {
		t.Error("expected oversized file to be rejected")
	}

	// Reject sensitive system paths (Linux /run, /etc + macOS /private/etc, /private/var/run, /private/var/db)
	// plus Windows device paths, mixed-slash device paths, and UNC network shares (M-R2-1, L1).
	for _, sysPath := range []string{
		"/etc/passwd",
		"/run/secrets/token",
		"/private/etc/hosts",
		"/private/var/run/docker.sock",
		"/private/var/db/auth.db",
		`\\.\PhysicalDrive0`,
		`\\?\C:\Windows\win.ini`,
		`\\./NUL`,
		`/\.\PhysicalDrive0`,
		`\\fileserver\share\payload.json`,
		"//fileserver/share/payload.json",
		"//./NUL",
	} {
		if _, err := ReadWebhookPayloadFile(sysPath, MaxWebhookBodyBytes); err == nil {
			t.Errorf("expected restricted/device/UNC path %q to be rejected", sysPath)
		}
	}

	// Verify canonical macOS root symlink allowlist helper (M-R2-1).
	if !isAllowedMacOSRootSymlink("darwin", "/var/folders/ab/T", "/private/var/folders/ab/T") {
		t.Error("expected darwin /var -> /private/var to be allowed")
	}
	if !isAllowedMacOSRootSymlink("darwin", "/tmp/work", "/private/tmp/work") {
		t.Error("expected darwin /tmp -> /private/tmp to be allowed")
	}
	if isAllowedMacOSRootSymlink("darwin", "/var/folders/ab/link", "/private/tmp/other") {
		t.Error("expected darwin nested symlink escape to be rejected")
	}
	if isAllowedMacOSRootSymlink("linux", "/var/folders/ab/T", "/private/var/folders/ab/T") {
		t.Error("expected linux /var -> /private/var to be rejected")
	}

	// Reject symlinks, relative parent symlinks, and absolute parent symlinks on Unix (M-R2-1).
	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(dir, "link.json")
		if err := os.Symlink(goodFile, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadWebhookPayloadFile(linkPath, MaxWebhookBodyBytes); err == nil {
			t.Error("expected symlink to be rejected")
		}

		// Relative parent-directory symlink (e.g. fixtures -> targetDir).
		relRoot := t.TempDir()
		targetDir := filepath.Join(relRoot, "real_target")
		if err := os.MkdirAll(targetDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(targetDir, "event.json"), []byte(`{"ok":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		parentLink := filepath.Join(relRoot, "fixtures")
		if err := os.Symlink(targetDir, parentLink); err != nil {
			t.Fatal(err)
		}
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(relRoot); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if _, err := ReadWebhookPayloadFile(filepath.Join("fixtures", "event.json"), MaxWebhookBodyBytes); err == nil {
			t.Error("expected relative path traversing a symlinked parent directory to be rejected")
		}

		// M-R2-1: Absolute path traversing a symlinked parent to a non-system dir (another TempDir) MUST fail.
		otherTemp := t.TempDir()
		otherFile := filepath.Join(otherTemp, "secret.json")
		if err := os.WriteFile(otherFile, []byte(`{"secret":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		absSymlinkParent := filepath.Join(dir, "workspace_link")
		if err := os.Symlink(otherTemp, absSymlinkParent); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadWebhookPayloadFile(filepath.Join(absSymlinkParent, "secret.json"), MaxWebhookBodyBytes); err == nil {
			t.Error("expected absolute path traversing a symlinked parent directory to a non-system dir to be rejected")
		}

		// Absolute symlinked parent resolving into /etc.
		etcLink := filepath.Join(dir, "etc_link")
		if err := os.Symlink("/etc", etcLink); err == nil {
			if _, err := ReadWebhookPayloadFile(filepath.Join(etcLink, "hosts"), MaxWebhookBodyBytes); err == nil {
				t.Error("expected absolute path resolving through symlink into /etc to be rejected")
			}
		}
	}
}

func TestWebhookValidSurrogatePairAcceptedAndReplayBeforeSecretCheck(t *testing.T) {
	const (
		secret = "whsec_surrogate_and_replay"
		ts     = int64(1700000000)
	)
	// Valid surrogate pair (\uD83D\uDE80 = rocket emoji) must pass strict JSON check.
	body := []byte(`{"event_id":"evt_emoji_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","note":"\uD83D\uDE80"}}`)
	sig, err := ComputeWebhookV1Signature(secret, ts, body)
	if err != nil {
		t.Fatal(err)
	}
	header := fmt.Sprintf("t=%d,v1=%s", ts, sig)

	res, err := VerifyWebhook(WebhookVerificationOptions{
		RawBody:          body,
		SignatureHeader:  header,
		Secrets:          [][]byte{[]byte(secret)},
		ToleranceSeconds: 300,
		Now:              time.Unix(ts, 0),
	})
	if err != nil {
		t.Fatalf("expected valid UTF-16 surrogate pair to succeed, got %v", err)
	}
	if res.EventID != "evt_emoji_1" {
		t.Fatalf("unexpected event_id: %q", res.EventID)
	}

	// L6: Escaped backslash followed by literal "uD800" ("\\uD800") is NOT a surrogate escape and MUST be accepted.
	escapedBody := []byte(`{"event_id":"evt_esc_bs_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","note":"\\uD800"}}`)
	escapedSig, err := ComputeWebhookV1Signature(secret, ts, escapedBody)
	if err != nil {
		t.Fatal(err)
	}
	resEsc, err := VerifyWebhook(WebhookVerificationOptions{
		RawBody:          escapedBody,
		SignatureHeader:  fmt.Sprintf("t=%d,v1=%s", ts, escapedSig),
		Secrets:          [][]byte{[]byte(secret)},
		ToleranceSeconds: 300,
		Now:              time.Unix(ts, 0),
	})
	if err != nil {
		t.Fatalf("expected escaped backslash + literal uD800 to be accepted, got %v", err)
	}
	if resEsc.Data["note"] != `\uD800` {
		t.Fatalf("expected note literal \\uD800, got %#v", resEsc.Data["note"])
	}

	// M2: Expired timestamp MUST fail with replay error even when Secrets is empty.
	_, err = VerifyWebhook(WebhookVerificationOptions{
		RawBody:          body,
		SignatureHeader:  header,
		Secrets:          nil,
		ToleranceSeconds: 300,
		Now:              time.Unix(ts+999, 0),
	})
	if err == nil || !strings.Contains(err.Error(), "replay tolerance") {
		t.Fatalf("expected replay tolerance error before secret lookup, got %v", err)
	}

	// Fresh timestamp with empty Secrets returns missing-secret error after dummy HMAC pass.
	_, err = VerifyWebhook(WebhookVerificationOptions{
		RawBody:          body,
		SignatureHeader:  header,
		Secrets:          nil,
		ToleranceSeconds: 300,
		Now:              time.Unix(ts, 0),
	})
	if err == nil || !strings.Contains(err.Error(), "signing secret is required") {
		t.Fatalf("expected missing secret error, got %v", err)
	}
}
