package paymos

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxWebhookBodyBytes     = int64(1048576) // 1 MiB
	MaxSignatureHeaderBytes = 4096
	MaxSignatureSegments    = 32
	MaxV1Signatures         = 16
	MaxWebhookSecrets       = 16
	MinWebhookSecretLength  = 8
	MaxTimestampDigits      = 19
	MaxJSONDepth            = 32
	MaxJSONNodes            = 10000
	DefaultReplayTolerance  = int64(300)
	MaxReplayTolerance      = int64(86400)
)

var (
	// Canonical Paymos webhook event families (18 event types total).
	invoiceWebhookEvents = map[string]struct{}{
		"invoice.awaiting_payment":  {},
		"invoice.confirming":        {},
		"invoice.underpaid_waiting": {},
		"invoice.paid":              {},
		"invoice.paid_over":         {},
		"invoice.underpaid":         {},
		"invoice.expired":           {},
		"invoice.cancelled":         {},
		"invoice.paid_late":         {},
	}
	withdrawalWebhookEvents = map[string]struct{}{
		"withdrawal.created":            {},
		"withdrawal.processing":         {},
		"withdrawal.completed":          {},
		"withdrawal.failed":             {},
		"withdrawal.cancelled":          {},
		"withdrawal.completion_rewound": {},
	}
	paymentChannelWebhookEvents = map[string]struct{}{
		"payment_channel.deposit.confirming": {},
		"payment_channel.deposit.reorged":    {},
		"payment_channel.deposit.confirmed":  {},
	}

	prototypePollutionKeys = map[string]struct{}{
		"__proto__":   {},
		"constructor": {},
		"prototype":   {},
	}

	sensitiveSystemPrefixes = []string{
		"/etc/",
		"/private/etc/",
		"/proc/",
		"/sys/",
		"/dev/",
		"/run/",
		"/var/run/",
		"/private/var/run/",
		"/private/var/db/",
		"/root/",
	}

	dummyWebhookSecret = []byte("whsec_dummy_constant_time_pad")
)

// ParsedWebhookSignature holds the parsed, validated fields of an X-Webhook-Signature header.
type ParsedWebhookSignature struct {
	Timestamp    int64
	TimestampStr string
	V1Digests    [][]byte
}

// WebhookVerificationOptions configures offline Paymos webhook verification.
type WebhookVerificationOptions struct {
	RawBody          []byte
	SignatureHeader  string
	Secrets          [][]byte
	ToleranceSeconds int64
	Now              time.Time
}

// WebhookVerificationResult carries verified Paymos webhook envelope metadata.
type WebhookVerificationResult struct {
	EventID        string
	EventType      string
	Version        int64
	OccurredAt     int64
	Timestamp      int64
	SkewSeconds    int64
	BodyBytes      int
	SignatureCount int
	Data           map[string]any
}

// ParseWebhookSecrets splits and validates a single or comma-separated rotating list of
// Paymos webhook signing secrets (for example "whsec_current,whsec_previous").
func ParseWebhookSecrets(raw string) ([][]byte, error) {
	if raw == "" {
		return nil, errors.New("webhook_secret is required")
	}
	parts := strings.Split(raw, ",")
	if len(parts) > MaxWebhookSecrets {
		return nil, fmt.Errorf("too many webhook signing secrets configured (maximum %d)", MaxWebhookSecrets)
	}

	seen := make(map[string]struct{}, len(parts))
	out := make([][]byte, 0, len(parts))
	for _, item := range parts {
		if err := validateWebhookSecret(item); err != nil {
			return nil, err
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, []byte(item))
	}
	if len(out) == 0 {
		return nil, errors.New("at least one webhook signing secret is required")
	}
	return out, nil
}

func validateWebhookSecret(s string) error {
	if s == "" {
		return errors.New("webhook signing secret must not be empty")
	}
	if !utf8.ValidString(s) {
		return errors.New("webhook signing secret must be valid UTF-8")
	}
	if strings.TrimSpace(s) != s {
		return errors.New("webhook signing secret must not have leading or trailing whitespace")
	}
	for _, r := range s {
		if r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return errors.New("webhook signing secret must not contain control characters")
		}
	}

	lower := strings.ToLower(s)
	if lower == "whsec_" || lower == "whsec_live_" || lower == "whsec_test_" {
		return errors.New("webhook signing secret must include secret material after its prefix")
	}
	for _, forbidden := range []string{"pk_", "rk_", "sk_", "rs_"} {
		if strings.HasPrefix(lower, forbidden) {
			return errors.New("webhook signing secret must not be a Paymos API key or API secret")
		}
	}
	if len(s) < MinWebhookSecretLength {
		return fmt.Errorf("webhook signing secret must be at least %d bytes", MinWebhookSecretLength)
	}
	return nil
}

// ParseWebhookSignatureHeader strictly parses a Paymos X-Webhook-Signature header
// (`t=<unix>,v1=<64-lowercase-hex>` with optional dual-v1 rotation or future v2+ segments).
func ParseWebhookSignatureHeader(header string) (ParsedWebhookSignature, error) {
	if len(header) == 0 || len(header) > MaxSignatureHeaderBytes {
		return ParsedWebhookSignature{}, errors.New("webhook signature header is missing, empty, or exceeds length limit")
	}
	for i := 0; i < len(header); i++ {
		b := header[i]
		if b < 0x20 || b >= 0x7f {
			return ParsedWebhookSignature{}, errors.New("webhook signature header contains disallowed control or non-ASCII characters")
		}
	}

	parts := strings.Split(header, ",")
	if len(parts) > MaxSignatureSegments {
		return ParsedWebhookSignature{}, errors.New("webhook signature header exceeds maximum segment count")
	}

	var (
		hasTimestamp bool
		timestamp    int64
		timestampStr string
		v1Digests    [][]byte
	)

	for _, rawPart := range parts {
		part := trimASCIISpaces(rawPart)
		if part == "" {
			return ParsedWebhookSignature{}, errors.New("webhook signature header contains an empty segment")
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq == len(part)-1 {
			return ParsedWebhookSignature{}, errors.New("webhook signature header contains a malformed segment")
		}
		key := part[:eq]
		val := part[eq+1:]
		if strings.IndexByte(key, ' ') != -1 || strings.IndexByte(val, ' ') != -1 {
			return ParsedWebhookSignature{}, errors.New("webhook signature header contains unexpected whitespace")
		}

		switch key {
		case "t":
			if hasTimestamp {
				return ParsedWebhookSignature{}, errors.New("webhook signature header contains duplicate timestamp (t=) entries")
			}
			ts, ok := parseCanonicalUnixTimestamp(val)
			if !ok {
				return ParsedWebhookSignature{}, errors.New("webhook signature timestamp (t=) must be a positive canonical Unix integer")
			}
			hasTimestamp = true
			timestamp = ts
			timestampStr = val

		case "v1":
			if len(v1Digests) >= MaxV1Signatures {
				return ParsedWebhookSignature{}, errors.New("webhook signature header exceeds maximum v1 signature count")
			}
			if !isLowerHex64(val) {
				return ParsedWebhookSignature{}, errors.New("webhook signature v1 digest must be 64 lowercase hexadecimal characters")
			}
			digest, err := hex.DecodeString(val)
			if err != nil || len(digest) != sha256.Size {
				return ParsedWebhookSignature{}, errors.New("webhook signature v1 digest is invalid hex")
			}
			v1Digests = append(v1Digests, digest)

		default:
			if !isFutureVersionKey(key) || !isLowerEvenHex(val) {
				return ParsedWebhookSignature{}, errors.New("webhook signature header contains an unrecognized or malformed component")
			}
		}
	}

	if !hasTimestamp || len(v1Digests) == 0 {
		return ParsedWebhookSignature{}, errors.New("webhook signature header requires both t= and at least one v1= digest")
	}

	return ParsedWebhookSignature{
		Timestamp:    timestamp,
		TimestampStr: timestampStr,
		V1Digests:    v1Digests,
	}, nil
}

// VerifyWebhook performs 100% offline constant-time HMAC-SHA256 verification of a Paymos
// webhook delivery, replay-window enforcement, and strict JSON envelope validation.
func VerifyWebhook(opts WebhookVerificationOptions) (*WebhookVerificationResult, error) {
	if len(opts.RawBody) == 0 {
		return nil, errors.New("webhook payload body must not be empty")
	}
	if int64(len(opts.RawBody)) > MaxWebhookBodyBytes {
		return nil, fmt.Errorf("webhook payload body (%d bytes) exceeds maximum limit (%d bytes)", len(opts.RawBody), MaxWebhookBodyBytes)
	}
	if opts.ToleranceSeconds < 0 || opts.ToleranceSeconds > MaxReplayTolerance {
		return nil, fmt.Errorf("replay_tolerance_seconds must be between 0 and %d", MaxReplayTolerance)
	}

	parsed, err := ParseWebhookSignatureHeader(opts.SignatureHeader)
	if err != nil {
		return nil, err
	}

	// Enforce replay tolerance BEFORE secret lookup/validation so expired deliveries always
	// fail uniformly with a replay error without consulting secret state.
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	nowUnix := now.Unix()
	skew, ok := absUnixDiff(nowUnix, parsed.Timestamp)
	if !ok || skew > opts.ToleranceSeconds {
		return nil, fmt.Errorf("webhook timestamp skew (%ds) exceeds replay tolerance (%ds)", skew, opts.ToleranceSeconds)
	}

	if len(opts.Secrets) == 0 {
		// Perform a constant-time dummy HMAC pass before reporting missing secret.
		_ = verifyWebhookHMAC([][]byte{dummyWebhookSecret}, parsed.TimestampStr, opts.RawBody, parsed.V1Digests)
		return nil, errors.New("at least one webhook signing secret is required")
	}
	if len(opts.Secrets) > MaxWebhookSecrets {
		return nil, fmt.Errorf("too many webhook signing secrets configured (maximum %d)", MaxWebhookSecrets)
	}
	for _, secret := range opts.Secrets {
		if err := validateWebhookSecret(string(secret)); err != nil {
			return nil, err
		}
	}

	if !verifyWebhookHMAC(opts.Secrets, parsed.TimestampStr, opts.RawBody, parsed.V1Digests) {
		return nil, errors.New("webhook HMAC-SHA256 signature verification failed")
	}

	env, err := parseAndValidateWebhookEnvelope(opts.RawBody)
	if err != nil {
		return nil, err
	}

	return &WebhookVerificationResult{
		EventID:        env.EventID,
		EventType:      env.EventType,
		Version:        env.Version,
		OccurredAt:     env.OccurredAt,
		Timestamp:      parsed.Timestamp,
		SkewSeconds:    skew,
		BodyBytes:      len(opts.RawBody),
		SignatureCount: len(parsed.V1Digests),
		Data:           env.Data,
	}, nil
}

// ComputeWebhookV1Signature computes the canonical Paymos webhook v1 lowercase hex signature
// over `{timestamp}.{rawBody}`.
func ComputeWebhookV1Signature(secret string, timestamp int64, rawBody []byte) (string, error) {
	if err := validateWebhookSecret(secret); err != nil {
		return "", err
	}
	if timestamp <= 0 {
		return "", errors.New("webhook timestamp must be a positive Unix integer")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// ReadWebhookPayloadFile reads a bounded regular file while rejecting NUL bytes,
// Windows device paths, path traversal (".."), symlinks (including parent-directory
// symlinks in relative paths), non-regular files (directories/FIFOs/devices),
// sensitive system paths (checked both before and after symlink resolution), and
// files exceeding maxBytes.
func ReadWebhookPayloadFile(path string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("webhook_payload_file must not be empty")
	}
	if maxBytes <= 0 || maxBytes > MaxWebhookBodyBytes {
		return nil, fmt.Errorf("max webhook payload size must be between 1 and %d bytes", MaxWebhookBodyBytes)
	}
	for i := 0; i < len(path); i++ {
		b := path[i]
		if b == 0 || b < 0x20 || b == 0x7f {
			return nil, errors.New("webhook_payload_file contains disallowed control or NUL characters")
		}
	}
	if isWindowsDevicePath(path) {
		return nil, errors.New("webhook_payload_file must not use Windows device path prefixes")
	}
	if containsPathTraversal(path) {
		return nil, errors.New("webhook_payload_file must not contain path traversal segments ('..')")
	}

	// For user-supplied relative paths, walk every parent directory segment via Lstat first.
	if !filepath.IsAbs(path) {
		if err := rejectRelativeParentSymlinks(path); err != nil {
			return nil, err
		}
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve webhook_payload_file path: %w", err)
	}
	if isRestrictedSystemPath(absPath) {
		return nil, errors.New("webhook_payload_file points to a restricted system directory")
	}

	cleanDir := filepath.Clean(filepath.Dir(absPath))
	evalDir, evalErr := filepath.EvalSymlinks(cleanDir)
	if evalErr != nil {
		return nil, fmt.Errorf("unable to resolve webhook_payload_file parent directory: %w", evalErr)
	}
	if runtime.GOOS != "windows" {
		if evalDir != cleanDir && !isAllowedMacOSRootSymlink(runtime.GOOS, cleanDir, evalDir) {
			return nil, errors.New("webhook_payload_file parent directory must not traverse a symbolic link")
		}
	} else {
		if err := rejectWindowsParentSymlinks(cleanDir); err != nil {
			return nil, err
		}
	}

	resolvedPath := filepath.Join(evalDir, filepath.Base(absPath))
	if isRestrictedSystemPath(resolvedPath) {
		return nil, errors.New("webhook_payload_file resolves into a restricted system directory")
	}

	lstatInfo, err := os.Lstat(resolvedPath)
	if err != nil {
		return nil, fmt.Errorf("unable to inspect webhook_payload_file: %w", err)
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("webhook_payload_file must not be a symbolic link")
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, errors.New("webhook_payload_file must be a regular file")
	}
	if lstatInfo.Size() > maxBytes {
		return nil, fmt.Errorf("webhook_payload_file (%d bytes) exceeds maximum limit (%d bytes)", lstatInfo.Size(), maxBytes)
	}

	f, err := openRegularNoFollow(resolvedPath)
	if err != nil {
		return nil, fmt.Errorf("unable to open webhook_payload_file: %w", err)
	}
	defer func() { _ = f.Close() }()

	// Re-verify parent directory resolution post-open to close parent-swap TOCTOU windows.
	postEvalDir, postErr := filepath.EvalSymlinks(cleanDir)
	if postErr != nil || postEvalDir != evalDir {
		return nil, errors.New("webhook_payload_file parent directory changed during open")
	}

	fstatInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("unable to stat opened webhook_payload_file: %w", err)
	}
	if !fstatInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, fstatInfo) {
		return nil, errors.New("webhook_payload_file changed during open or is not a regular file")
	}
	if fstatInfo.Size() > maxBytes {
		return nil, fmt.Errorf("webhook_payload_file (%d bytes) exceeds maximum limit (%d bytes)", fstatInfo.Size(), maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read webhook_payload_file: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("webhook_payload_file exceeds maximum limit (%d bytes)", maxBytes)
	}
	if len(data) == 0 {
		return nil, errors.New("webhook_payload_file is empty")
	}
	return data, nil
}

func isWindowsDevicePath(p string) bool {
	// Normalize backslashes to forward slashes so Windows device prefixes (\\.\, \\?\),
	// mixed-slash variants (\\./, /\.\), and UNC network shares (\\host\share, //host/share)
	// are all blocked uniformly.
	slash := strings.ReplaceAll(p, "\\", "/")
	return strings.HasPrefix(slash, "//")
}

func isAllowedMacOSRootSymlink(goos, cleanDir, evalDir string) bool {
	if goos != "darwin" {
		return false
	}
	if cleanDir == "/var" || strings.HasPrefix(cleanDir, "/var/") ||
		cleanDir == "/tmp" || strings.HasPrefix(cleanDir, "/tmp/") {
		return evalDir == "/private"+cleanDir
	}
	return false
}

func rejectWindowsParentSymlinks(cleanDir string) error {
	vol := filepath.VolumeName(cleanDir)
	rest := strings.TrimPrefix(cleanDir, vol)
	rest = strings.TrimLeft(rest, `\/`)
	if rest == "" {
		return nil
	}
	cur := vol + string(filepath.Separator)
	for _, seg := range strings.Split(filepath.ToSlash(rest), "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("unable to inspect webhook_payload_file parent directory: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("webhook_payload_file parent directory must not be a symbolic link")
		}
	}
	return nil
}

func isRestrictedSystemPath(p string) bool {
	lowerClean := strings.ToLower(filepath.ToSlash(filepath.Clean(p)))
	for _, prefix := range sensitiveSystemPrefixes {
		trimmed := strings.TrimSuffix(prefix, "/")
		if lowerClean == trimmed || strings.HasPrefix(lowerClean, prefix) {
			return true
		}
	}
	return false
}

func rejectRelativeParentSymlinks(relPath string) error {
	cleanDir := filepath.Clean(filepath.Dir(relPath))
	if cleanDir == "." || cleanDir == "" {
		return nil
	}
	segs := strings.Split(filepath.ToSlash(cleanDir), "/")
	cur := ""
	for _, seg := range segs {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = filepath.Join(cur, seg)
		}
		info, err := os.Lstat(cur)
		if err != nil {
			// Let the subsequent os.Lstat(path) produce a consistent error if missing.
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("webhook_payload_file parent directory must not be a symbolic link")
		}
	}
	return nil
}

func containsPathTraversal(p string) bool {
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func verifyWebhookHMAC(secrets [][]byte, timestampStr string, rawBody []byte, v1Digests [][]byte) bool {
	prefix := make([]byte, len(timestampStr)+1)
	copy(prefix, timestampStr)
	prefix[len(timestampStr)] = '.'

	// Evaluate every (secret, v1Digest) pair in constant time without short-circuiting.
	var matched int
	for _, secret := range secrets {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(prefix)
		_, _ = mac.Write(rawBody)
		expected := mac.Sum(nil)

		for _, candidate := range v1Digests {
			matched |= subtle.ConstantTimeCompare(expected, candidate)
		}
	}
	return matched == 1
}

type validatedEnvelope struct {
	EventID    string
	EventType  string
	Version    int64
	OccurredAt int64
	Data       map[string]any
}

func parseAndValidateWebhookEnvelope(rawBody []byte) (validatedEnvelope, error) {
	val, err := parseStrictJSON(rawBody, MaxJSONDepth, MaxJSONNodes)
	if err != nil {
		return validatedEnvelope{}, err
	}
	root, ok := val.(map[string]any)
	if !ok {
		return validatedEnvelope{}, errors.New("webhook payload JSON root must be an object")
	}

	eventID, ok := root["event_id"].(string)
	if !ok || !isSafeIdentifier(eventID) {
		return validatedEnvelope{}, errors.New("webhook payload field 'event_id' must be a safe non-empty ASCII identifier")
	}

	eventType, ok := root["event_type"].(string)
	if !ok || !isSafeIdentifier(eventType) {
		return validatedEnvelope{}, errors.New("webhook payload field 'event_type' must be a safe non-empty ASCII identifier")
	}
	if !IsCanonicalWebhookEvent(eventType) {
		return validatedEnvelope{}, fmt.Errorf("unrecognized Paymos webhook event_type %q", eventType)
	}

	version, ok := jsonInt64(root["version"])
	if !ok || version < 1 {
		return validatedEnvelope{}, errors.New("webhook payload field 'version' must be a positive integer")
	}

	occurredAt, ok := jsonInt64(root["occurred_at"])
	if !ok || occurredAt < 0 {
		return validatedEnvelope{}, errors.New("webhook payload field 'occurred_at' must be a non-negative Unix integer")
	}

	data, ok := root["data"].(map[string]any)
	if !ok {
		return validatedEnvelope{}, errors.New("webhook payload field 'data' must be a JSON object")
	}

	// Enforce domain object identifier per canonical event family.
	if _, isInv := invoiceWebhookEvents[eventType]; isInv {
		if id, ok := data["invoice_id"].(string); !ok || strings.TrimSpace(id) == "" {
			return validatedEnvelope{}, errors.New("invoice webhook data must contain a non-empty 'invoice_id'")
		}
	} else if _, isWdr := withdrawalWebhookEvents[eventType]; isWdr {
		if id, ok := data["withdrawal_id"].(string); !ok || strings.TrimSpace(id) == "" {
			return validatedEnvelope{}, errors.New("withdrawal webhook data must contain a non-empty 'withdrawal_id'")
		}
	} else if _, isDep := paymentChannelWebhookEvents[eventType]; isDep {
		if id, ok := data["id"].(string); !ok || strings.TrimSpace(id) == "" {
			return validatedEnvelope{}, errors.New("payment channel deposit webhook data must contain a non-empty 'id'")
		}
	}

	return validatedEnvelope{
		EventID:    eventID,
		EventType:  eventType,
		Version:    version,
		OccurredAt: occurredAt,
		Data:       data,
	}, nil
}

// IsCanonicalWebhookEvent reports whether eventType is one of the 18 canonical Paymos webhook events.
func IsCanonicalWebhookEvent(eventType string) bool {
	if _, ok := invoiceWebhookEvents[eventType]; ok {
		return true
	}
	if _, ok := withdrawalWebhookEvents[eventType]; ok {
		return true
	}
	_, ok := paymentChannelWebhookEvents[eventType]
	return ok
}

// parseStrictJSON validates strict UTF-8, rejects BOM, rejects unpaired UTF-16 surrogates,
// caps nesting depth & total nodes, rejects duplicate object keys, rejects prototype-pollution
// keys, and rejects trailing tokens.
func parseStrictJSON(raw []byte, maxDepth, maxNodes int) (any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("JSON payload contains invalid UTF-8 bytes")
	}
	if bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return nil, errors.New("JSON payload must not start with a UTF-8 BOM")
	}
	if err := checkJSONDepthIterative(raw, maxDepth); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	nodes := 0
	val, err := decodeStrictValue(dec, 0, maxDepth, &nodes, maxNodes)
	if err != nil {
		return nil, err
	}
	// Reject any trailing tokens after the root JSON value.
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("invalid trailing JSON content: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", tok)
	}
	return val, nil
}

func checkJSONDepthIterative(raw []byte, maxDepth int) error {
	depth := 0
	inString := false
	n := len(raw)

	for i := 0; i < n; {
		b := raw[i]
		if inString {
			if b == '"' {
				inString = false
				i++
				continue
			}
			if b == '\\' {
				if i+1 >= n {
					return errors.New("JSON payload contains truncated escape sequence")
				}
				if raw[i+1] == 'u' {
					code, ok := parseJSONHex4(raw, i+2)
					if !ok {
						return errors.New("JSON payload contains malformed \\u escape sequence")
					}
					if code >= 0xd800 && code <= 0xdbff {
						// High surrogate MUST be immediately paired with a low surrogate (\uDC00-\uDFFF).
						if i+11 >= n || raw[i+6] != '\\' || raw[i+7] != 'u' {
							return errors.New("JSON payload contains an unpaired high UTF-16 surrogate")
						}
						low, okLow := parseJSONHex4(raw, i+8)
						if !okLow || low < 0xdc00 || low > 0xdfff {
							return errors.New("JSON payload contains an unpaired high UTF-16 surrogate")
						}
						i += 12
						continue
					}
					if code >= 0xdc00 && code <= 0xdfff {
						return errors.New("JSON payload contains an unpaired low UTF-16 surrogate")
					}
					i += 6
					continue
				}
				i += 2
				continue
			}
			i++
			continue
		}

		switch b {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return fmt.Errorf("JSON nesting depth exceeds maximum allowed limit (%d)", maxDepth)
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return errors.New("JSON payload contains unmatched closing delimiter")
			}
		}
		i++
	}
	if inString || depth != 0 {
		return errors.New("JSON payload has unterminated string or unbalanced delimiters")
	}
	return nil
}

func parseJSONHex4(raw []byte, offset int) (uint16, bool) {
	if offset+4 > len(raw) {
		return 0, false
	}
	var val uint16
	for j := 0; j < 4; j++ {
		b := raw[offset+j]
		var digit uint16
		switch {
		case b >= '0' && b <= '9':
			digit = uint16(b - '0')
		case b >= 'a' && b <= 'f':
			digit = uint16(b-'a') + 10
		case b >= 'A' && b <= 'F':
			digit = uint16(b-'A') + 10
		default:
			return 0, false
		}
		val = (val << 4) | digit
	}
	return val, true
}

func decodeStrictValue(dec *json.Decoder, depth, maxDepth int, nodes *int, maxNodes int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON payload: %w", err)
	}
	return decodeStrictFromToken(dec, tok, depth, maxDepth, nodes, maxNodes)
}

func decodeStrictFromToken(dec *json.Decoder, tok json.Token, depth, maxDepth int, nodes *int, maxNodes int) (any, error) {
	*nodes++
	if *nodes > maxNodes {
		return nil, fmt.Errorf("JSON payload exceeds maximum allowed node count (%d)", maxNodes)
	}

	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}

	switch delim {
	case '{':
		if depth+1 > maxDepth {
			return nil, fmt.Errorf("JSON nesting depth exceeds maximum allowed limit (%d)", maxDepth)
		}
		obj := make(map[string]any)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("invalid JSON object key: %w", err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("JSON object key must be a string")
			}
			if _, forbidden := prototypePollutionKeys[key]; forbidden {
				return nil, fmt.Errorf("forbidden JSON key rejected: %q", key)
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("duplicate JSON object key rejected: %q", key)
			}
			val, err := decodeStrictValue(dec, depth+1, maxDepth, nodes, maxNodes)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, errors.New("unterminated JSON object")
		}
		return obj, nil

	case '[':
		if depth+1 > maxDepth {
			return nil, fmt.Errorf("JSON nesting depth exceeds maximum allowed limit (%d)", maxDepth)
		}
		arr := make([]any, 0)
		for dec.More() {
			val, err := decodeStrictValue(dec, depth+1, maxDepth, nodes, maxNodes)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, errors.New("unterminated JSON array")
		}
		return arr, nil

	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", string(delim))
	}
}

func jsonInt64(v any) (int64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	s := num.String()
	if strings.ContainsAny(s, ".eE") {
		return 0, false
	}
	parsed, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func isSafeIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == ':' || b == '-') {
			return false
		}
	}
	return true
}

func parseCanonicalUnixTimestamp(val string) (int64, bool) {
	if len(val) < 1 || len(val) > MaxTimestampDigits || val[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(val); i++ {
		if val[i] < '0' || val[i] > '9' {
			return 0, false
		}
	}
	ts, err := strconv.ParseInt(val, 10, 64)
	if err != nil || ts <= 0 {
		return 0, false
	}
	return ts, true
}

func isLowerHex64(val string) bool {
	if len(val) != 64 {
		return false
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func isFutureVersionKey(key string) bool {
	if len(key) < 2 || key[0] != 'v' || key[1] == '0' {
		return false
	}
	if key == "v1" {
		return false
	}
	for i := 1; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return false
		}
	}
	return true
}

func isLowerEvenHex(val string) bool {
	if len(val) < 2 || len(val)%2 != 0 {
		return false
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func trimASCIISpaces(s string) string {
	start := 0
	for start < len(s) && s[start] == ' ' {
		start++
	}
	end := len(s)
	for end > start && s[end-1] == ' ' {
		end--
	}
	return s[start:end]
}

func absUnixDiff(a, b int64) (int64, bool) {
	if a < 0 || b <= 0 {
		return 0, false
	}
	if a >= b {
		return a - b, true
	}
	return b - a, true
}
