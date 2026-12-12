package paymos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

// MaxEnvmanValueBytes caps exported Bitrise output values to protect the envstore.
const MaxEnvmanValueBytes = 4096

// EnvExporter exports Bitrise Step output variables to downstream workflow steps.
type EnvExporter interface {
	Export(ctx context.Context, key, value string) error
}

// EnvmanExporter writes Step outputs via Bitrise's `envman add --key <key> --no-expand`
// with the output value strictly piped on stdin — never exposing values in command argv (`ps`).
type EnvmanExporter struct {
	LookPath  func(file string) (string, error)
	LookupEnv func(key string) (string, bool)
	RunCmd    func(ctx context.Context, binPath string, args []string, stdin string) (string, error)
	Redactor  *Redactor
}

// NewEnvmanExporter returns an EnvmanExporter backed by real `exec.LookPath` and `os/exec`.
func NewEnvmanExporter(redactor *Redactor) *EnvmanExporter {
	return &EnvmanExporter{
		LookPath:  exec.LookPath,
		LookupEnv: os.LookupEnv,
		RunCmd:    runEnvmanCommand,
		Redactor:  redactor,
	}
}

// Export writes a single key/value pair into the Bitrise envstore using `envman add`.
// Rejects invalid key names, ASCII control bytes (including NUL/CR/LF/ESC), and values
// exceeding MaxEnvmanValueBytes. When neither `envman` is on PATH nor `ENVMAN_ENVSTORE_PATH`
// is set (such as a standalone local run outside Bitrise), Export skips cleanly and returns nil.
func (e *EnvmanExporter) Export(ctx context.Context, key, value string) error {
	if !isValidOutputEnvKey(key) {
		return fmt.Errorf("%w: invalid Bitrise output variable name %q", ErrConfig, key)
	}
	if len(value) > MaxEnvmanValueBytes {
		return fmt.Errorf("%w: output value for %s exceeds maximum length (%d bytes)", ErrConfig, key, MaxEnvmanValueBytes)
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b < 0x20 || b == 0x7f {
			return fmt.Errorf("%w: output value for %s contains disallowed control characters", ErrConfig, key)
		}
	}

	lookPath := e.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	lookupEnv := e.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	runCmd := e.RunCmd
	if runCmd == nil {
		runCmd = runEnvmanCommand
	}

	envStorePath, hasEnvStore := lookupEnv("ENVMAN_ENVSTORE_PATH")
	envmanPath, lookErr := lookPath("envman")
	if lookErr != nil {
		if hasEnvStore && strings.TrimSpace(envStorePath) != "" {
			return fmt.Errorf("ENVMAN_ENVSTORE_PATH is set but 'envman' binary was not found in PATH")
		}
		// Standalone execution outside Bitrise CLI: skip envman gracefully.
		return nil
	}

	// Pass ONLY --key and --no-expand on argv; value is strictly piped over stdin.
	args := []string{"add", "--key", key, "--no-expand"}
	output, err := runCmd(ctx, envmanPath, args, value)
	if err != nil {
		detail := strings.TrimSpace(output)
		if e.Redactor != nil {
			detail = e.Redactor.Scrub(detail)
			err = e.Redactor.ScrubError(err)
		}
		if detail != "" {
			return fmt.Errorf("envman export failed for %s: %v (%s)", key, err, detail)
		}
		return fmt.Errorf("envman export failed for %s: %v", key, err)
	}
	return nil
}

func runEnvmanCommand(ctx context.Context, binPath string, args []string, stdin string) (string, error) {
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	err := cmd.Run()
	return combined.String(), err
}

func isValidOutputEnvKey(key string) bool {
	if len(key) == 0 || len(key) > 64 {
		return false
	}
	if key[0] < 'A' || key[0] > 'Z' {
		return false
	}
	for i := 1; i < len(key); i++ {
		b := key[i]
		if !((b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_') {
			return false
		}
	}
	return true
}

// ValidateSafeCheckoutURL ensures a returned checkout URL uses https:// with a valid
// hostname and without embedded userinfo credentials or unsafe control characters before
// exporting PAYMOS_CHECKOUT_URL.
func ValidateSafeCheckoutURL(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 2048 {
		return "", errors.New("payment_url exceeds maximum allowed length")
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b >= 0x7f {
			return "", errors.New("payment_url contains unsafe whitespace or control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("payment_url is not a valid URL")
	}
	if strings.ToLower(u.Scheme) != "https" {
		return "", errors.New("payment_url must use https://")
	}
	if u.User != nil {
		return "", errors.New("payment_url must not embed userinfo credentials")
	}
	if u.Hostname() == "" {
		return "", errors.New("payment_url must include a valid hostname")
	}
	return raw, nil
}
