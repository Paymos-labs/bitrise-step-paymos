package paymos

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	MaxHTTPResponseBytes = int64(1048576) // 1 MiB
	DefaultMaxRetries    = 2
	DefaultRetryDelay    = 150 * time.Millisecond
	MaxRetryAfterDelay   = 10 * time.Second
	maxRetryExponent     = 10
)

var (
	// ErrRedirectBlocked is returned whenever an HTTP 3xx redirect is encountered.
	ErrRedirectBlocked = errors.New("HTTP redirect blocked to prevent credential forwarding or SSRF")
	// ErrSSRFBlocked is returned whenever a hostname or resolved IP targets a non-global/private address.
	ErrSSRFBlocked = errors.New("connection blocked: target resolves to a non-global or restricted IP address")

	ipv6Loopback = netip.MustParseAddr("::1")

	// Comprehensive IPv4/IPv6 special-purpose, tunneling, NAT64, documentation, and deprecated
	// address ranges blocked at both DNS resolution and OS socket connect() time.
	restrictedPrefixes = mustParsePrefixes([]string{
		"0.0.0.0/8",          // "This" network (RFC 1122)
		"100.64.0.0/10",      // Shared Address Space / CGNAT (RFC 6598)
		"192.0.0.0/24",       // IETF Protocol Assignments (RFC 6890)
		"192.0.2.0/24",       // TEST-NET-1 (RFC 5737)
		"192.88.99.0/24",     // Deprecated 6to4 Relay Anycast (RFC 7526)
		"198.18.0.0/15",      // Benchmarking (RFC 2544)
		"198.51.100.0/24",    // TEST-NET-2 (RFC 5737)
		"203.0.113.0/24",     // TEST-NET-3 (RFC 5737)
		"240.0.0.0/4",        // Reserved (RFC 1112)
		"255.255.255.255/32", // Limited Broadcast
		"::/96",              // Deprecated IPv4-compatible IPv6 (RFC 4291)
		"::ffff:0:0:0/96",    // IPv4-translated SIIT (RFC 2765)
		"64:ff9b::/96",       // NAT64 well-known (RFC 6052)
		"64:ff9b:1::/48",     // NAT64 local-use (RFC 8215)
		"100::/64",           // Discard-Only (RFC 6666)
		"2001::/23",          // IETF Protocol Assignments incl. Teredo & Benchmarking (RFC 2928)
		"2001:db8::/32",      // Documentation (RFC 3849)
		"2002::/16",          // 6to4 (RFC 3056)
		"3fff::/20",          // Documentation (RFC 9637)
		"5f00::/16",          // SRv6 SIDs (RFC 9602)
		"fec0::/10",          // Deprecated Site-Local (RFC 3879)
	})
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// ClientOption configures a hardened Paymos HTTP Client.
type ClientOption func(*Client) error

// Client is a zero-dependency, SSRF-hardened, no-redirect Paymos Merchant API client.
type Client struct {
	baseURL           string
	apiKeyID          string
	apiSecret         string
	httpClient        *http.Client
	maxRetries        int
	baseDelay         time.Duration
	timeout           time.Duration
	clock             func() time.Time
	sleep             func(context.Context, time.Duration) error
	redactor          *Redactor
	allowTestLoopback bool
	correlationID     string
}

// APIError represents an RFC 9457 Problem Details or HTTP error returned by Paymos.
type APIError struct {
	StatusCode int
	Code       string
	Detail     string
	Title      string
}

func (e *APIError) Error() string {
	if e.Code != "" && e.Detail != "" {
		return fmt.Sprintf("Paymos API returned HTTP %d (%s): %s", e.StatusCode, e.Code, e.Detail)
	}
	if e.Detail != "" {
		return fmt.Sprintf("Paymos API returned HTTP %d: %s", e.StatusCode, e.Detail)
	}
	return fmt.Sprintf("Paymos API returned HTTP %d", e.StatusCode)
}

// WithCredentials sets Paymos HMAC-SHA256 API credentials on the client.
func WithCredentials(apiKeyID, apiSecret string) ClientOption {
	return func(c *Client) error {
		c.apiKeyID = apiKeyID
		c.apiSecret = apiSecret
		return nil
	}
}

// WithTimeout configures the per-request HTTP timeout.
func WithTimeout(d time.Duration) ClientOption {
	return func(c *Client) error {
		if d <= 0 {
			return errors.New("HTTP timeout must be positive")
		}
		c.timeout = d
		return nil
	}
}

// WithRetryPolicy overrides the retry count and base backoff delay.
func WithRetryPolicy(maxRetries int, baseDelay time.Duration) ClientOption {
	return func(c *Client) error {
		if maxRetries < 0 || baseDelay < 0 {
			return errors.New("invalid retry policy")
		}
		c.maxRetries = maxRetries
		c.baseDelay = baseDelay
		return nil
	}
}

// WithClock overrides the clock used for request timestamps.
func WithClock(clock func() time.Time) ClientOption {
	return func(c *Client) error {
		if clock != nil {
			c.clock = clock
		}
		return nil
	}
}

// WithSleep overrides the backoff sleep function (useful in unit tests).
func WithSleep(fn func(context.Context, time.Duration) error) ClientOption {
	return func(c *Client) error {
		if fn != nil {
			c.sleep = fn
		}
		return nil
	}
}

// WithRedactor sets the Redactor used to scrub error messages and API responses.
func WithRedactor(r *Redactor) ClientOption {
	return func(c *Client) error {
		if r != nil {
			c.redactor = r
		}
		return nil
	}
}

// WithCorrelationID sets an optional X-Correlation-Id header for request tracing.
func WithCorrelationID(id string) ClientOption {
	return func(c *Client) error {
		clean := sanitizeHeaderToken(id, 64)
		c.correlationID = clean
		return nil
	}
}

// WithTransport injects a custom http.RoundTripper (primarily for unit tests).
// CheckRedirect remains disabled so redirects are never followed even with a custom transport.
func WithTransport(rt http.RoundTripper) ClientOption {
	return func(c *Client) error {
		if rt == nil {
			return errors.New("transport must not be nil")
		}
		c.httpClient = &http.Client{
			Transport:     rt,
			Timeout:       c.timeout,
			CheckRedirect: refuseAllRedirects,
		}
		return nil
	}
}

// WithTestLoopbackBaseURL allows binding the client to a local loopback httptest server
// (http://127.0.0.1:<port>, http://localhost:<port>, or http://[::1]:<port>) in tests only.
// Production configuration never exposes or invokes this option.
func WithTestLoopbackBaseURL(raw string) ClientOption {
	return func(c *Client) error {
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("invalid test base URL: %w", err)
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if (u.Scheme != "http" && u.Scheme != "https") || (host != "127.0.0.1" && host != "localhost" && host != "::1") {
			return errors.New("WithTestLoopbackBaseURL only permits loopback hosts (127.0.0.1, localhost, ::1)")
		}
		c.baseURL = strings.TrimRight(raw, "/")
		c.allowTestLoopback = true
		return nil
	}
}

// NewClient creates a hardened Paymos Merchant API client pinned to https://api.paymos.io.
func NewClient(opts ...ClientOption) (*Client, error) {
	c := &Client{
		baseURL:    DefaultAPIBaseURL,
		maxRetries: DefaultMaxRetries,
		baseDelay:  DefaultRetryDelay,
		timeout:    time.Duration(DefaultTimeoutSeconds) * time.Second,
		clock:      time.Now,
		sleep:      sleepContext,
		redactor:   NewRedactor(),
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	// Register credentials on the final Redactor AFTER all options have been applied so
	// option order (WithCredentials before or after WithRedactor) never loses secret registration.
	if c.redactor != nil {
		c.redactor.Add(c.apiKeyID, c.apiSecret)
	}
	if !c.allowTestLoopback {
		canonical, err := ValidateProductionBaseURL(c.baseURL)
		if err != nil {
			return nil, err
		}
		c.baseURL = canonical
	}
	if c.httpClient == nil {
		c.httpClient = newHardenedHTTPClient(c.timeout, c.allowTestLoopback)
	} else {
		c.httpClient.Timeout = c.timeout
		c.httpClient.CheckRedirect = refuseAllRedirects
	}
	return c, nil
}

func newHardenedHTTPClient(timeout time.Duration, allowLoopback bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid socket address", ErrSSRFBlocked)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: invalid socket IP", ErrSSRFBlocked)
			}
			return ValidateResolvedAddr(ip, allowLoopback)
		},
	}
	transport := &http.Transport{
		Proxy: nil, // Do not route signed requests through ambient HTTP_PROXY/HTTPS_PROXY.
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialValidatedAddress(ctx, dialer, network, addr, allowLoopback)
		},
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: refuseAllRedirects,
	}
}

func refuseAllRedirects(*http.Request, []*http.Request) error {
	return ErrRedirectBlocked
}

func dialValidatedAddress(ctx context.Context, dialer *net.Dialer, network, addr string, allowLoopback bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid target address", ErrSSRFBlocked)
	}
	cleanHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if cleanHost == "" {
		return nil, fmt.Errorf("%w: empty hostname", ErrSSRFBlocked)
	}
	if !allowLoopback && (strings.HasSuffix(cleanHost, ".localhost") || strings.HasSuffix(cleanHost, ".local") || strings.HasSuffix(cleanHost, ".internal")) {
		return nil, fmt.Errorf("%w: local/internal hostnames are blocked", ErrSSRFBlocked)
	}

	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		if err := ValidateResolvedAddr(ip, allowLoopback); err != nil {
			return nil, err
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("DNS lookup failed for %q", cleanHost)
	}

	validAddrs := make([]netip.Addr, 0, len(ips))
	for _, ipAddr := range ips {
		parsed, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, fmt.Errorf("%w: invalid resolved IP", ErrSSRFBlocked)
		}
		if ipAddr.Zone != "" {
			return nil, fmt.Errorf("%w: scoped/zone-ID IP addresses are blocked", ErrSSRFBlocked)
		}
		if err := ValidateResolvedAddr(parsed, allowLoopback); err != nil {
			return nil, err
		}
		validAddrs = append(validAddrs, parsed.Unmap())
	}

	var lastErr error
	for _, ip := range validAddrs {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// ValidateResolvedAddr enforces global public unicast destinations (rejecting private,
// link-local/cloud metadata, CGNAT, NAT64, 6to4, Teredo, SRv6, SIIT, site-local, deprecated
// IPv4-compatible IPv6, multicast, unspecified, reserved, and loopback unless allowLoopback
// is explicitly enabled for tests).
func ValidateResolvedAddr(addr netip.Addr, allowLoopback bool) error {
	if !addr.IsValid() || addr.Zone() != "" {
		return fmt.Errorf("%w: invalid or scoped IP address", ErrSSRFBlocked)
	}

	// Check canonical loopback FIRST (before ::/96, which encloses ::1).
	if (addr.Is4() && addr.IsLoopback()) || addr == ipv6Loopback {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("%w: loopback address blocked", ErrSSRFBlocked)
	}
	if addr.Is4In6() {
		unmapped := addr.Unmap()
		if unmapped.IsLoopback() {
			if allowLoopback {
				return nil
			}
			return fmt.Errorf("%w: IPv4-mapped loopback address blocked", ErrSSRFBlocked)
		}
	}

	// Check restricted IPv4/IPv6 special-purpose ranges before unmapping IPv4-mapped addresses.
	for _, prefix := range restrictedPrefixes {
		if prefix.Contains(addr) {
			return fmt.Errorf("%w: restricted IP range", ErrSSRFBlocked)
		}
	}

	if addr.Is4In6() {
		addr = addr.Unmap()
		for _, prefix := range restrictedPrefixes {
			if prefix.Contains(addr) {
				return fmt.Errorf("%w: restricted IPv4-mapped range", ErrSSRFBlocked)
			}
		}
	}

	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		!addr.IsGlobalUnicast() {
		return fmt.Errorf("%w: non-global IP address blocked", ErrSSRFBlocked)
	}
	return nil
}

// ServerTimeResponse models GET /v1/time.
type ServerTimeResponse struct {
	ServerTime int64 `json:"server_time"`
}

// CreateInvoiceRequest models POST /v1/invoices.
type CreateInvoiceRequest struct {
	ProjectID       string `json:"project_id"`
	Amount          string `json:"amount"`
	Currency        string `json:"currency"`
	Network         string `json:"network,omitempty"`
	ExternalOrderID string `json:"external_order_id"`
}

// ConfirmPaymentRequest models POST /v1/invoices/{id}/confirm-payment.
type ConfirmPaymentRequest struct {
	Currency string `json:"currency"`
	Network  string `json:"network"`
}

// SimulatePaymentRequest models POST /v1/sandbox/invoices/{id}/simulate-payment.
type SimulatePaymentRequest struct {
	Stage string `json:"stage"`
}

// InvoicePayment models the payment block on a Paymos invoice response.
type InvoicePayment struct {
	Currency string `json:"currency"`
	Network  string `json:"network"`
	Address  string `json:"address"`
	Expected string `json:"expected"`
}

// InvoiceResponse models the Paymos invoice resource returned by create/confirm/simulate/get.
type InvoiceResponse struct {
	InvoiceID  string          `json:"invoice_id"`
	ProjectID  string          `json:"project_id"`
	Status     string          `json:"status"`
	IsFinal    bool            `json:"is_final"`
	IsTest     bool            `json:"is_test"`
	PaymentURL string          `json:"payment_url"`
	Payment    *InvoicePayment `json:"payment,omitempty"`
	PaidLateAt *int64          `json:"paid_late_at,omitempty"`
}

// GetTime calls the unauthenticated GET /v1/time endpoint.
func (c *Client) GetTime(ctx context.Context) (ServerTimeResponse, error) {
	var out ServerTimeResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/time", "", nil, false, &out); err != nil {
		return ServerTimeResponse{}, err
	}
	if out.ServerTime <= 0 {
		return ServerTimeResponse{}, errors.New("GET /v1/time response did not include a positive integer server_time")
	}
	return out, nil
}

// CreateInvoice calls authenticated POST /v1/invoices.
func (c *Client) CreateInvoice(ctx context.Context, req CreateInvoiceRequest) (InvoiceResponse, error) {
	var out InvoiceResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/invoices", "", req, true, &out); err != nil {
		return InvoiceResponse{}, err
	}
	return out, nil
}

// ConfirmInvoicePayment calls authenticated POST /v1/invoices/{id}/confirm-payment.
func (c *Client) ConfirmInvoicePayment(ctx context.Context, invoiceID string, req ConfirmPaymentRequest) (InvoiceResponse, error) {
	var out InvoiceResponse
	path := "/v1/invoices/" + EncodePathSegment(invoiceID) + "/confirm-payment"
	if err := c.doJSON(ctx, http.MethodPost, path, "", req, true, &out); err != nil {
		return InvoiceResponse{}, err
	}
	return out, nil
}

// SimulateInvoicePayment calls authenticated POST /v1/sandbox/invoices/{id}/simulate-payment.
func (c *Client) SimulateInvoicePayment(ctx context.Context, invoiceID, stage string) (InvoiceResponse, error) {
	var out InvoiceResponse
	path := "/v1/sandbox/invoices/" + EncodePathSegment(invoiceID) + "/simulate-payment"
	if err := c.doJSON(ctx, http.MethodPost, path, "", SimulatePaymentRequest{Stage: stage}, true, &out); err != nil {
		return InvoiceResponse{}, err
	}
	return out, nil
}

// GetInvoice calls authenticated GET /v1/invoices/{id}.
func (c *Client) GetInvoice(ctx context.Context, invoiceID string) (InvoiceResponse, error) {
	var out InvoiceResponse
	path := "/v1/invoices/" + EncodePathSegment(invoiceID)
	if err := c.doJSON(ctx, http.MethodGet, path, "", nil, true, &out); err != nil {
		return InvoiceResponse{}, err
	}
	return out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path, query string, payload any, authenticated bool, target any) error {
	upperMethod := strings.ToUpper(method)
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("failed to marshal request JSON: %w", err)
		}
	}

	fullURL := c.baseURL + path + query

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}

		req, err := http.NewRequestWithContext(ctx, upperMethod, fullURL, bodyReader)
		if err != nil {
			return c.redactor.ScrubError(fmt.Errorf("failed to construct HTTP request: %w", err))
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", PluginUserAgent)
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.correlationID != "" {
			req.Header.Set("X-Correlation-Id", c.correlationID)
		}

		if authenticated {
			if c.apiKeyID == "" || c.apiSecret == "" {
				return fmt.Errorf("%w: authenticated Paymos request requires api_key_id and api_secret", ErrConfig)
			}
			ts := strconv.FormatInt(c.clock().Unix(), 10)
			req.Header.Set("Authorization", AuthorizationHeader(c.apiKeyID, c.apiSecret, ts, upperMethod, path, query, body))
			req.Header.Set("X-Request-Timestamp", ts)
		}

		resp, doErr := c.httpClient.Do(req)
		if doErr != nil {
			if errors.Is(doErr, ErrRedirectBlocked) {
				return fmt.Errorf("%w: %w", ErrSecurity, ErrRedirectBlocked)
			}
			if errors.Is(doErr, ErrSSRFBlocked) {
				return fmt.Errorf("%w: %w", ErrSecurity, ErrSSRFBlocked)
			}
			if attempt < c.maxRetries && isSafeMethod(upperMethod) {
				if err := c.sleep(ctx, c.backoffDelay(attempt, "")); err != nil {
					return err
				}
				continue
			}
			return c.redactor.ScrubError(fmt.Errorf("Paymos API transport error on %s %s: %w", upperMethod, path, doErr))
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			_ = resp.Body.Close()
			return fmt.Errorf("%w: %w (HTTP %d)", ErrSecurity, ErrRedirectBlocked, resp.StatusCode)
		}

		respBody, readErr := readBoundedHTTPBody(resp)
		_ = resp.Body.Close()
		if readErr != nil {
			return c.redactor.ScrubError(readErr)
		}

		if attempt < c.maxRetries && (resp.StatusCode == http.StatusTooManyRequests ||
			(resp.StatusCode >= 500 && isSafeMethod(upperMethod))) {
			if err := c.sleep(ctx, c.backoffDelay(attempt, resp.Header.Get("Retry-After"))); err != nil {
				return err
			}
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return c.buildAPIError(resp.StatusCode, respBody)
		}

		if target == nil {
			return nil
		}
		if len(respBody) == 0 {
			return errors.New("Paymos API returned an empty response body where JSON was expected")
		}
		if _, err := parseStrictJSON(respBody, MaxJSONDepth, MaxJSONNodes); err != nil {
			return c.redactor.ScrubError(fmt.Errorf("Paymos API returned unsafe or malformed JSON: %w", err))
		}
		if err := json.Unmarshal(respBody, target); err != nil {
			return c.redactor.ScrubError(fmt.Errorf("failed to decode Paymos API response JSON: %w", err))
		}
		return nil
	}

	return errors.New("Paymos API request exhausted retries")
}

func readBoundedHTTPBody(resp *http.Response) ([]byte, error) {
	if resp.ContentLength > MaxHTTPResponseBytes {
		return nil, fmt.Errorf("Paymos API response Content-Length (%d bytes) exceeds limit (%d bytes)", resp.ContentLength, MaxHTTPResponseBytes)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxHTTPResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed reading Paymos API response body: %w", err)
	}
	if int64(len(data)) > MaxHTTPResponseBytes {
		return nil, fmt.Errorf("Paymos API response body exceeds maximum allowed size (%d bytes)", MaxHTTPResponseBytes)
	}
	return data, nil
}

func (c *Client) buildAPIError(status int, body []byte) error {
	apiErr := &APIError{
		StatusCode: status,
		Code:       fmt.Sprintf("http_%d", status),
	}
	if len(body) > 0 {
		var problem struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
			Code   string `json:"code"`
		}
		if err := json.Unmarshal(body, &problem); err == nil {
			if code := strings.TrimSpace(problem.Code); code != "" {
				apiErr.Code = truncateString(c.redactor.Scrub(code), 64)
			}
			detail := strings.TrimSpace(problem.Detail)
			if detail == "" {
				detail = strings.TrimSpace(problem.Title)
			}
			if detail != "" {
				apiErr.Detail = truncateString(c.redactor.Scrub(detail), 240)
			}
			if title := strings.TrimSpace(problem.Title); title != "" {
				apiErr.Title = truncateString(c.redactor.Scrub(title), 120)
			}
		}
	}
	return apiErr
}

func (c *Client) backoffDelay(attempt int, retryAfter string) time.Duration {
	shift := attempt
	if shift < 0 {
		shift = 0
	}
	if shift > maxRetryExponent {
		shift = maxRetryExponent
	}
	var delay time.Duration
	if c.baseDelay > MaxRetryAfterDelay {
		delay = MaxRetryAfterDelay
	} else {
		delay = c.baseDelay << uint(shift)
		if delay < 0 || delay > MaxRetryAfterDelay {
			delay = MaxRetryAfterDelay
		}
	}
	if ra, ok := parseRetryAfterHeader(retryAfter, c.clock()); ok && ra > delay {
		delay = ra
	}
	if delay > MaxRetryAfterDelay {
		delay = MaxRetryAfterDelay
	}
	return delay
}

func parseRetryAfterHeader(value string, now time.Time) (time.Duration, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0, false
	}
	if isAllASCIIDigits(trimmed) {
		secs, err := strconv.ParseInt(trimmed, 10, 64)
		maxSecs := int64(MaxRetryAfterDelay / time.Second)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				return MaxRetryAfterDelay, true
			}
			return 0, false
		}
		if secs > maxSecs {
			return MaxRetryAfterDelay, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		d := t.Sub(now)
		if d < 0 {
			return 0, true
		}
		if d > MaxRetryAfterDelay {
			return MaxRetryAfterDelay, true
		}
		return d, true
	}
	return 0, false
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isSafeMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func truncateString(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes])
}

func sanitizeHeaderToken(s string, maxLen int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		}
	}
	return b.String()
}
