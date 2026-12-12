package paymos

import (
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const redactedToken = "[REDACTED]"

var (
	ansiEscapeRe = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)

	jsonEscapeReplacer = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

	// Credential & secret scrubbing patterns applied to raw text AND decoded shadow views.
	// When a pattern has a capturing group (submatch 1), only group 1 is replaced so surrounding
	// delimiters or parameter prefixes remain readable.
	secretPatterns = []*regexp.Regexp{
		// Paymos API keys, payout keys, API secrets, and rs_ tokens (live/test or generic suffix).
		// Allow inline \uXXXX or \xXX escapes inside raw tokens so embedded escapes cannot truncate redaction.
		regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])((?:pk|rk|sk|rs)_(?:live|test)_(?:\\u[0-9a-f]{4}|\\x[0-9a-f]{2}|[^\s"'` + "`" + `,;)}\]\\])+)`),
		regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])((?:pk|rk|sk|rs)_[A-Za-z0-9._-]{4,256})`),
		// Paymos webhook signing secrets.
		regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])(whsec_(?:\\u[0-9a-f]{4}|\\x[0-9a-f]{2}|[^\s"'` + "`" + `,;)}\]\\])+)`),
		// Paymos HMAC-SHA256 authorization token.
		regexp.MustCompile(`(?i)(HMAC-SHA256\s+[A-Za-z0-9._~+/-]+:[A-Za-z0-9+/=_-]{8,})`),
		// Generic auth scheme tokens (never leave raw credentials in CI logs).
		regexp.MustCompile(`(?i)\b(Bearer\s+[A-Za-z0-9._~+/=-]{6,})`),
		regexp.MustCompile(`(?i)\b(Basic\s+[A-Za-z0-9+/=]{8,})`),
		// Webhook signature header lines and standalone t=.../v1=... digests.
		regexp.MustCompile(`(?i)\bX-Webhook-Signature\s*[:=]\s*([^\r\n"']{1,512})`),
		regexp.MustCompile(`(?i)\b(t=[1-9][0-9]{0,18}(?:,\s*v[1-9][0-9]*=[0-9a-f]{16,128})+)`),
		regexp.MustCompile(`(?i)\b(v1=[0-9a-f]{16,128})\b`),
		// Query parameter secrets.
		regexp.MustCompile(`(?i)[?&](?:api_?key|api_?secret|webhook_?secret|secret|token|signature)=([^&\s"']+)`),
	}
)

// Redactor scrubs Paymos credentials, webhook signatures, auth tokens, registered secret
// values (including URL-encoded, Base64 Std/RawStd/URL/RawURL, JSON-escaped, hex-escaped,
// and single/double percent-encoded variants), ANSI escape sequences, and control characters
// from CI logs and error messages.
type Redactor struct {
	mu       sync.RWMutex
	literals []string
	seen     map[string]struct{}
}

// NewRedactor creates a Redactor pre-populated with any known sensitive values.
func NewRedactor(secrets ...string) *Redactor {
	r := &Redactor{
		seen: make(map[string]struct{}),
	}
	r.Add(secrets...)
	return r
}

// Add registers additional raw secret values to scrub from all future outputs.
func (r *Redactor) Add(secrets ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = make(map[string]struct{})
	}
	for _, s := range secrets {
		if len(s) < 4 {
			continue
		}
		r.addLiteralLocked(s)
		if escaped := url.QueryEscape(s); escaped != "" && escaped != s {
			r.addLiteralLocked(escaped)
		}
		if pathEsc := url.PathEscape(s); pathEsc != "" && pathEsc != s {
			r.addLiteralLocked(pathEsc)
		}
		if jsonEsc := jsonEscapeReplacer.Replace(s); jsonEsc != "" && jsonEsc != s {
			r.addLiteralLocked(jsonEsc)
		}
		if len(s) >= 8 {
			raw := []byte(s)
			for _, encoded := range []string{
				base64.StdEncoding.EncodeToString(raw),
				base64.RawStdEncoding.EncodeToString(raw),
				base64.URLEncoding.EncodeToString(raw),
				base64.RawURLEncoding.EncodeToString(raw),
			} {
				if encoded != "" {
					r.addLiteralLocked(encoded)
				}
			}
		}
	}
}

func (r *Redactor) addLiteralLocked(lit string) {
	if _, exists := r.seen[lit]; exists {
		return
	}
	r.seen[lit] = struct{}{}
	r.literals = append(r.literals, lit)
}

// Scrub sanitizes single-line text for safe terminal/CI output.
func (r *Redactor) Scrub(text string) string {
	return r.scrub(text, false)
}

// ScrubMultiline sanitizes multiline text while preserving LF newlines.
func (r *Redactor) ScrubMultiline(text string) string {
	return r.scrub(text, true)
}

// ScrubError returns a new error whose message has been scrubbed by the Redactor.
func (r *Redactor) ScrubError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(r.Scrub(err.Error()))
}

type byteSpan struct {
	start int
	end   int
}

type shadowView struct {
	text   string
	starts []int
	ends   []int
}

func (r *Redactor) scrub(input string, multiline bool) string {
	if input == "" {
		return ""
	}

	text := ansiEscapeRe.ReplaceAllString(input, "")
	text = stripControlChars(text, multiline)
	if text == "" {
		return ""
	}

	views := buildShadowViews(text)
	var spans []byteSpan

	var lits []string
	if r != nil {
		r.mu.RLock()
		lits = append(lits, r.literals...)
		r.mu.RUnlock()
	}

	// 1. Scrub registered literals across raw text, 1-pass decoded view, and 2-pass decoded view.
	for _, lit := range lits {
		for _, v := range views {
			offset := 0
			for offset < len(v.text) {
				idx := strings.Index(v.text[offset:], lit)
				if idx < 0 {
					break
				}
				abs := offset + idx
				spans = append(spans, byteSpan{
					start: v.starts[abs],
					end:   v.ends[abs+len(lit)-1],
				})
				offset = abs + len(lit)
			}
		}
	}

	// 2. Scrub credential & signature patterns across BOTH raw text AND decoded views so
	// embedded escapes (\u0022, %22, %2522) cannot truncate pattern matching and leak suffixes.
	for _, pat := range secretPatterns {
		for _, v := range views {
			matches := pat.FindAllStringSubmatchIndex(v.text, -1)
			for _, m := range matches {
				var mStart, mEnd int
				if len(m) >= 4 && m[2] >= 0 && m[3] > m[2] {
					mStart, mEnd = m[2], m[3]
				} else if len(m) >= 2 && m[0] >= 0 && m[1] > m[0] {
					mStart, mEnd = m[0], m[1]
				} else {
					continue
				}
				if mStart < len(v.starts) && mEnd-1 < len(v.ends) {
					spans = append(spans, byteSpan{
						start: v.starts[mStart],
						end:   v.ends[mEnd-1],
					})
				}
			}
		}
	}

	if len(spans) == 0 {
		return text
	}

	merged := mergeSpans(spans)
	var b strings.Builder
	b.Grow(len(text))
	cursor := 0
	for _, sp := range merged {
		if sp.start > cursor {
			b.WriteString(text[cursor:sp.start])
		}
		b.WriteString(redactedToken)
		cursor = sp.end
	}
	if cursor < len(text) {
		b.WriteString(text[cursor:])
	}
	return b.String()
}

func stripControlChars(s string, multiline bool) string {
	if multiline {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if multiline && (r == '\n' || r == '\t') {
			b.WriteRune(r)
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			if !multiline {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// buildShadowViews returns the identity raw view plus up to 2 bounded decoding passes
// (supporting \/, \", \\, \xXX, \uXXXX, %XX, and double-encoded %25XX / \\uXXXX) with
// exact original byte-span mappings back into raw text.
func buildShadowViews(text string) []shadowView {
	n := len(text)
	rawStarts := make([]int, n)
	rawEnds := make([]int, n)
	for i := 0; i < n; i++ {
		rawStarts[i] = i
		rawEnds[i] = i + 1
	}
	rawView := shadowView{text: text, starts: rawStarts, ends: rawEnds}

	pass1Text, p1Starts, p1Ends := decodeShadowPass(text)
	if pass1Text == text {
		return []shadowView{rawView}
	}
	pass1View := shadowView{text: pass1Text, starts: p1Starts, ends: p1Ends}

	pass2Text, p2Starts, p2Ends := decodeShadowPass(pass1Text)
	if pass2Text == pass1Text {
		return []shadowView{rawView, pass1View}
	}
	origStarts := make([]int, len(pass2Text))
	origEnds := make([]int, len(pass2Text))
	for i := 0; i < len(pass2Text); i++ {
		origStarts[i] = p1Starts[p2Starts[i]]
		origEnds[i] = p1Ends[p2Ends[i]-1]
	}
	pass2View := shadowView{text: pass2Text, starts: origStarts, ends: origEnds}
	return []shadowView{rawView, pass1View, pass2View}
}

func decodeShadowPass(text string) (string, []int, []int) {
	n := len(text)
	decoded := make([]byte, 0, n)
	starts := make([]int, 0, n)
	ends := make([]int, 0, n)

	for i := 0; i < n; {
		ch := text[i]
		if ch == '\\' && i+1 < n {
			next := text[i+1]
			switch next {
			case '/', '"', '\\':
				decoded = append(decoded, next)
				starts = append(starts, i)
				ends = append(ends, i+2)
				i += 2
				continue
			case 'x', 'X':
				if i+3 < n && isHexSlice(text[i+2:i+4]) {
					if code, err := strconv.ParseUint(text[i+2:i+4], 16, 32); err == nil && code >= 0x20 && code <= 0x7e {
						decoded = append(decoded, byte(code))
						starts = append(starts, i)
						ends = append(ends, i+4)
						i += 4
						continue
					}
				}
			case 'u', 'U':
				if i+5 < n && isHexSlice(text[i+2:i+6]) {
					if code, err := strconv.ParseUint(text[i+2:i+6], 16, 32); err == nil && code >= 0x20 && code <= 0x7e {
						decoded = append(decoded, byte(code))
						starts = append(starts, i)
						ends = append(ends, i+6)
						i += 6
						continue
					}
				}
			}
		}
		if ch == '%' && i+2 < n && isHexSlice(text[i+1:i+3]) {
			if code, err := strconv.ParseUint(text[i+1:i+3], 16, 32); err == nil && code >= 0x20 && code <= 0x7e {
				decoded = append(decoded, byte(code))
				starts = append(starts, i)
				ends = append(ends, i+3)
				i += 3
				continue
			}
		}
		decoded = append(decoded, ch)
		starts = append(starts, i)
		ends = append(ends, i+1)
		i++
	}

	return string(decoded), starts, ends
}

func isHexSlice(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func mergeSpans(spans []byteSpan) []byteSpan {
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	merged := make([]byteSpan, 0, len(spans))
	merged = append(merged, spans[0])
	for _, sp := range spans[1:] {
		last := &merged[len(merged)-1]
		if sp.start <= last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
		} else {
			merged = append(merged, sp)
		}
	}
	return merged
}
