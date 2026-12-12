package paymos

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestSSRFValidateResolvedAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.10",
		"169.254.169.254", // AWS/GCP/Azure metadata
		"100.64.0.1",      // CGNAT
		"0.0.0.0",
		"224.0.0.1",
		"240.0.0.1",
		"fe80::1",
		"fc00::1",
		"::ffff:169.254.169.254",
		"::ffff:127.0.0.1",
		"64:ff9b::a9fe:a9fe",       // NAT64
		"2002:0a00:0001::1",        // 6to4
		"2001::1",                  // Teredo
		"198.18.0.1",               // Benchmarking
		"::127.0.0.1",              // Deprecated IPv4-compatible IPv6 (::/96)
		"::ffff:0:169.254.169.254", // IPv4-translated SIIT (::ffff:0:0:0/96)
		"fec0::1",                  // Deprecated site-local (fec0::/10)
		"3fff::1",                  // Documentation (3fff::/20)
		"192.88.99.1",              // 6to4 relay anycast (192.88.99.0/24)
		"2001:2::1",                // IETF benchmarking (2001::/23)
		"5f00::1",                  // SRv6 SIDs (5f00::/16)
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := ValidateResolvedAddr(addr, false); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("expected ErrSSRFBlocked for %s, got %v", raw, err)
		}
	}

	// Loopback (127.0.0.1, ::1, ::ffff:127.0.0.1) is allowed ONLY when allowLoopback=true (unit tests).
	for _, lb := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"} {
		if err := ValidateResolvedAddr(netip.MustParseAddr(lb), true); err != nil {
			t.Errorf("expected loopback %s allowed when allowLoopback=true, got %v", lb, err)
		}
	}
	// Cloud metadata and all 7 special-purpose ranges remain blocked even when allowLoopback=true.
	for _, stillBlocked := range []string{
		"169.254.169.254",
		"::127.0.0.1",
		"::ffff:0:169.254.169.254",
		"fec0::1",
		"3fff::1",
		"192.88.99.1",
		"2001:2::1",
		"5f00::1",
	} {
		if err := ValidateResolvedAddr(netip.MustParseAddr(stillBlocked), true); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("expected %s blocked even when allowLoopback=true, got %v", stillBlocked, err)
		}
	}

	// Public global unicast IPs are permitted.
	for _, pub := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if err := ValidateResolvedAddr(netip.MustParseAddr(pub), false); err != nil {
			t.Errorf("expected public IP %s allowed, got %v", pub, err)
		}
	}
}

func TestHardenedHTTPClientDefaults(t *testing.T) {
	hc := newHardenedHTTPClient(10*time.Second, false)
	tr, ok := hc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", hc.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("expected Proxy to be nil to avoid ambient proxy interception")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS MinVersion TLS 1.2, got %+v", tr.TLSClientConfig)
	}
	if tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must never be enabled")
	}
	// H3: Socket-level Control and DialContext must block loopback/metadata IPs when allowLoopback=false.
	if _, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:1"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected DialContext to block 127.0.0.1 with ErrSSRFBlocked, got %v", err)
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "169.254.169.254:80"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected DialContext to block 169.254.169.254 with ErrSSRFBlocked, got %v", err)
	}
}

func TestClientBlocksRedirects(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "https://attacker.invalid/steal", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	client, err := NewClient(
		WithTestLoopbackBaseURL(srv.URL),
		WithCredentials("pk_test_abc", "sk_test_xyz"),
		WithRetryPolicy(0, 0),
	)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.GetTime(context.Background())
	if !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 request before redirect block, got %d", hits.Load())
	}
}

func TestClientResponseSizeCap(t *testing.T) {
	oversized := strings.Repeat("a", int(MaxHTTPResponseBytes)+10)
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(oversized)),
		}, nil
	})
	client, err := NewClient(WithTransport(rt), WithRetryPolicy(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetTime(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

func TestClientRetryPolicyContract(t *testing.T) {
	noSleep := func(context.Context, time.Duration) error { return nil }

	// GET retries HTTP 503 up to maxRetries.
	t.Run("get_retries_503", func(t *testing.T) {
		attempts := 0
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			attempts++
			if attempts < 3 {
				return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"detail":"busy"}`))}, nil
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"server_time":1700000000}`))}, nil
		})
		client, _ := NewClient(WithTransport(rt), WithRetryPolicy(2, time.Millisecond), WithSleep(noSleep))
		res, err := client.GetTime(context.Background())
		if err != nil || res.ServerTime != 1700000000 || attempts != 3 {
			t.Fatalf("expected 3 attempts and success, got attempts=%d res=%+v err=%v", attempts, res, err)
		}
	})

	// POST does NOT retry HTTP 503.
	t.Run("post_does_not_retry_503", func(t *testing.T) {
		attempts := 0
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			attempts++
			return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"code":"unavailable","detail":"down"}`))}, nil
		})
		client, _ := NewClient(
			WithCredentials("pk_test_k", "sk_test_s"),
			WithTransport(rt),
			WithRetryPolicy(2, time.Millisecond),
			WithSleep(noSleep),
		)
		_, err := client.CreateInvoice(context.Background(), CreateInvoiceRequest{ProjectID: "prj_1", Amount: "10.00", Currency: "USD", ExternalOrderID: "ord-1"})
		if err == nil || attempts != 1 {
			t.Fatalf("POST must not retry 503: attempts=%d err=%v", attempts, err)
		}
	})

	// POST retries HTTP 429 and honors Retry-After header.
	t.Run("post_retries_429", func(t *testing.T) {
		attempts := 0
		var slept time.Duration
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			attempts++
			if attempts == 1 {
				return &http.Response{
					StatusCode: 429,
					Header:     http.Header{"Retry-After": []string{"2"}},
					Body:       io.NopCloser(strings.NewReader(`{"code":"rate_limit","detail":"slow down"}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: 201,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"invoice_id":"inv_1","project_id":"prj_1","status":"awaiting_client","is_test":true}`)),
			}, nil
		})
		client, _ := NewClient(
			WithCredentials("pk_test_k", "sk_test_s"),
			WithTransport(rt),
			WithRetryPolicy(2, time.Millisecond),
			WithSleep(func(_ context.Context, d time.Duration) error {
				slept = d
				return nil
			}),
		)
		inv, err := client.CreateInvoice(context.Background(), CreateInvoiceRequest{ProjectID: "prj_1", Amount: "10.00", Currency: "USD", ExternalOrderID: "ord-1"})
		if err != nil || inv.InvoiceID != "inv_1" || attempts != 2 {
			t.Fatalf("expected 429 retry to succeed: attempts=%d inv=%+v err=%v", attempts, inv, err)
		}
		if slept != 2*time.Second {
			t.Fatalf("expected Retry-After delay 2s, got %v", slept)
		}
	})

	// API error body containing secret material is scrubbed even when WithCredentials
	// is passed BEFORE WithRedactor (H2 option-order regression test).
	t.Run("api_error_scrubs_secrets_regardless_of_option_order", func(t *testing.T) {
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 401,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"code":"invalid_auth","detail":"rejected custom_secret_xyz_999"}`)),
			}, nil
		})
		red := NewRedactor()
		client, _ := NewClient(
			WithCredentials("pk_test_order_key", "custom_secret_xyz_999"),
			WithRedactor(red),
			WithTransport(rt),
			WithRetryPolicy(0, 0),
		)
		_, err := client.GetInvoice(context.Background(), "inv_1")
		if err == nil || strings.Contains(err.Error(), "custom_secret_xyz_999") {
			t.Fatalf("API error leaked secret when WithCredentials preceded WithRedactor: %v", err)
		}
	})

	// L2: Empty 200 body when a JSON target is expected fails closed.
	t.Run("empty_200_body_rejected", func(t *testing.T) {
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		})
		client, _ := NewClient(WithTransport(rt), WithRetryPolicy(0, 0))
		if _, err := client.GetTime(context.Background()); err == nil || !strings.Contains(err.Error(), "empty response body") {
			t.Fatalf("expected empty response body error, got %v", err)
		}
	})

	// L3: Backoff exponent overflow cap, clock-relative Retry-After HTTP-date, UTF-8 safe truncation.
	t.Run("backoff_clock_and_utf8_truncate", func(t *testing.T) {
		fixedNow := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		client, _ := NewClient(
			WithClock(func() time.Time { return fixedNow }),
			WithRetryPolicy(2, 150*time.Millisecond),
		)
		if d := client.backoffDelay(100, ""); d <= 0 || d > MaxRetryAfterDelay {
			t.Fatalf("backoffDelay(100) overflowed or exceeded cap: %v", d)
		}
		httpDate := fixedNow.Add(4 * time.Second).Format(http.TimeFormat)
		if d, ok := parseRetryAfterHeader(httpDate, fixedNow); !ok || d != 4*time.Second {
			t.Fatalf("parseRetryAfterHeader(HTTP-date) = %v, %v; want 4s, true", d, ok)
		}
		// L2: Huge numeric Retry-After clamps cleanly to MaxRetryAfterDelay without int64 nanosecond overflow.
		for _, huge := range []string{"9223372037", "999999999999999999999999", "3600"} {
			if d, ok := parseRetryAfterHeader(huge, fixedNow); !ok || d != MaxRetryAfterDelay {
				t.Fatalf("parseRetryAfterHeader(%q) = %v, %v; want %v, true", huge, d, ok, MaxRetryAfterDelay)
			}
		}
		if _, ok := parseRetryAfterHeader("-5", fixedNow); ok {
			t.Fatal("negative Retry-After must not parse as numeric delay")
		}
		// Multi-byte UTF-8 truncation must never split a rune.
		s := "привет🚀мир"
		tr := truncateString(s, 7)
		if tr != "привет🚀" {
			t.Fatalf("truncateString(%q, 7) = %q, want %q", s, tr, "привет🚀")
		}
	})

	// L5: JSON parse/unmarshal errors scrub echoed secrets.
	t.Run("json_parse_error_scrubs_secrets", func(t *testing.T) {
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"sk_test_dup_leak_777":1,"sk_test_dup_leak_777":2}`)),
			}, nil
		})
		client, _ := NewClient(
			WithCredentials("pk_test_k", "sk_test_dup_leak_777"),
			WithTransport(rt),
			WithRetryPolicy(0, 0),
		)
		_, err := client.GetTime(context.Background())
		if err == nil || strings.Contains(err.Error(), "sk_test_dup_leak_777") {
			t.Fatalf("JSON parse error leaked secret: %v", err)
		}
	})
}
