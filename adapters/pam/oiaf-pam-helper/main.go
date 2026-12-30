// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

// oiaf-pam-helper is the PAM-side enforcement point for OIAF. It is designed
// to be invoked from pam_exec.so (expose_authtok) during the auth phase:
//
//	auth [success=ok ignore=ignore default=die] pam_exec.so expose_authtok /usr/local/bin/oiaf-pam-exec
//
// /usr/local/bin/oiaf-pam-exec is a root-owned, mode 0755 wrapper that loads
// /etc/oiaf/pam-env (mode 0600) and then execs /usr/local/bin/oiaf-pam-helper
// with its arguments; neither the wrapper nor the PAM fragment contains
// credentials. The selective ignore=ignore control accepts only PAM_IGNORE;
// pam_exec returns that result during pam_setcred, which the live proof
// exercises after approval. The helper never exits with pam_exec's PAM_IGNORE
// status (25). Helper failures, PAM_SYSTEM_ERR, PAM_AUTH_ERR and all other
// non-success results still fail closed.
//
// Flow:
//  1. Read the PAM environment (PAM_USER, PAM_SERVICE, PAM_TYPE, PAM_RHOST,
//     PAM_TTY). Non-auth PAM types pass through without an evaluation.
//  2. Build an AccessRequest and call the OIAF core /v1/access/evaluate.
//  3. Map the decision to a PAM exit code:
//     allow     -> PAM_SUCCESS (0)
//     deny      -> PAM_AUTH_ERR (7)
//     alert     -> PAM_SUCCESS (0) with a warning on stderr
//     challenge -> prompt for the TOTP code on the PAM TTY (stdin
//     fallback when no TTY is attached), verify it, then
//     allow on approval / deny on rejection.
//  4. Fail closed on any OIAF or transport error unless OIAF_PAM_FAIL_OPEN
//     is explicitly set (dangerous; intended for audited rollouts only).
//     Malformed, challenge-less or unrecognised responses always fail
//     closed, regardless of OIAF_PAM_FAIL_OPEN. Every JSON body the helper
//     sends is built with encoding/json (never by string concatenation).
//
// Limits: unit tests of this helper do not certify sshd/PAM behaviour, and
// they do not resolve the ambiguity of an SSH password and a TOTP code both
// being read from the same stdin/PAM conversation. Live Linux integration
// testing remains a separate required gate.
//
// Exit codes: 0 = PAM_SUCCESS, 6 = PAM_CONV_ERR, 7 = PAM_AUTH_ERR,
// 8 = PAM_SYSTEM_ERR. Never logs secrets, TOTP codes, or authtok values.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/Schildkrote/oiaf/tools/adapter-sdk"
	"github.com/pquerna/otp/totp"
	"golang.org/x/term"
)

const (
	exitSuccess   = 0 // PAM_SUCCESS
	exitConvErr   = 6 // PAM_CONV_ERR
	exitAuthErr   = 7 // PAM_AUTH_ERR
	exitSysErr    = 8 // PAM_SYSTEM_ERR
	exitAuthtok   = 9 // PAM_AUTHTOK_ERR (unused; reserved for future authtok checks)
	_             = exitAuthtok
	defaultServer = "http://127.0.0.1:8080"
)

// pams that make no sense to challenge (account/session/open_session/...);
// the auth-phase decision is authoritative and the rest passes through.
var skipPAMTypes = map[string]bool{
	"account":       true,
	"session":       true,
	"open_session":  true,
	"close_session": true,
}

type config struct {
	server   string
	token    string
	timeout  time.Duration
	failOpen bool
	totpFile string // test seam: file containing a TOTP secret used to self-verify

	user    string
	groups  []string
	service string
	rhost   string
	tty     string
}

func logf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "oiaf-pam-helper: "+format+"\n", args...)
}

func loadConfig() (*config, error) {
	cfg := &config{
		server:   envOr("OIAF_SERVER", defaultServer),
		token:    os.Getenv("OIAF_ADAPTER_TOKEN"),
		totpFile: os.Getenv("OIAF_PAM_TOTP_FILE"),
		user:     os.Getenv("PAM_USER"),
		service:  os.Getenv("PAM_SERVICE"),
		rhost:    os.Getenv("PAM_RHOST"),
		tty:      os.Getenv("PAM_TTY"),
	}
	if v := os.Getenv("OIAF_PAM_GROUPS"); v != "" {
		for _, g := range strings.Split(v, ",") {
			if g = strings.TrimSpace(g); g != "" {
				cfg.groups = append(cfg.groups, g)
			}
		}
	}
	if d := envInt("OIAF_PAM_TIMEOUT", 5); d > 0 {
		cfg.timeout = time.Duration(d) * time.Second
	} else {
		cfg.timeout = 5 * time.Second
	}
	if v := os.Getenv("OIAF_PAM_FAIL_OPEN"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("OIAF_PAM_FAIL_OPEN must be a boolean: %w", err)
		}
		cfg.failOpen = b
	}
	if cfg.user == "" {
		return nil, errors.New("PAM_USER not set")
	}
	if cfg.service == "" {
		return nil, errors.New("PAM_SERVICE not set")
	}
	return cfg, nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// buildRequest maps the PAM environment onto an OIAF AccessRequest. PAM does
// not hand the helper the user's groups; when they are known (e.g. exported
// by a preceding PAM module via OIAF_PAM_GROUPS) they are forwarded so group
// conditions can be evaluated server-side.
func buildRequest(cfg *config) map[string]interface{} {
	// ssh/logins are the sensitive services; sudo escalates to high.
	sensitivity := "medium"
	if cfg.service == "sudo" {
		sensitivity = "high"
	}
	ident := map[string]interface{}{
		"username": cfg.user,
		"type":     "person",
	}
	if len(cfg.groups) > 0 {
		ident["groups"] = cfg.groups
	}
	return map[string]interface{}{
		"identity": ident,
		"resource": map[string]interface{}{
			"type":        cfg.service,
			"name":        cfg.service,
			"sensitivity": sensitivity,
		},
		"protocol": map[string]interface{}{"name": "pam"},
		"source":   map[string]interface{}{},
		"device":   map[string]interface{}{"managed": false, "compliant": true},
		"context": map[string]interface{}{
			"mfa_recent":  false,
			"interactive": true,
		},
	}
}

// Response size and shape limits. The OIAF core is trusted only as far as its
// answers validate; anything else is treated as a failure.
const (
	maxChallengeIDLen = 128
	maxLoggedReasons  = 8
	maxLoggedLen      = 200
)

// evalResponse is the validated subset of the /v1/access/evaluate response.
type evalResponse struct {
	Decision  string         `json:"decision"`
	RiskScore *float64       `json:"risk_score"`
	Reasons   []string       `json:"reasons"`
	Challenge *challengeInfo `json:"challenge"`
}

type challengeInfo struct {
	ID      string   `json:"id"`
	Methods []string `json:"methods"`
}

// verifyResponse is the validated subset of the challenge verify response.
type verifyResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// errMalformed marks a response that is syntactically or semantically invalid.
// Malformed responses always fail closed, even when OIAF_PAM_FAIL_OPEN is set:
// fail-open is only for an unreachable server, never for an answer we cannot
// trust.
var errMalformed = errors.New("malformed OIAF response")

// verifyBody is the TOTP verify request. It is always built with
// json.Marshal so quotes, backslashes and control characters in the code can
// never alter the JSON structure.
type verifyBody struct {
	Method string `json:"method"`
	Code   string `json:"code"`
}

func buildVerifyBody(code string) ([]byte, error) {
	return json.Marshal(verifyBody{Method: "totp", Code: code})
}

// decodeStrict decodes exactly one JSON object into v, rejecting empty
// bodies, trailing data, and values of the wrong type. Errors never include
// the body so server-supplied content cannot leak into logs.
func decodeStrict(raw []byte, v interface{}) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed[0] != '{' {
		return fmt.Errorf("%w: not a JSON object", errMalformed)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %s", errMalformed, jsonErrKind(err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data", errMalformed)
	}
	return nil
}

// jsonErrKind describes a decode failure without echoing input bytes.
func jsonErrKind(err error) string {
	var ute *json.UnmarshalTypeError
	var se *json.SyntaxError
	switch {
	case errors.As(err, &ute):
		return "field " + sanitizeLog(ute.Field) + " has wrong type"
	case errors.As(err, &se):
		return "invalid JSON syntax"
	default:
		return "invalid JSON"
	}
}

// sanitizeLog makes a server-supplied string safe for a single log line:
// control characters are replaced and the length is capped.
func sanitizeLog(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxLoggedLen {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func sanitizeReasons(reasons []string) []string {
	out := make([]string, 0, len(reasons))
	for i, r := range reasons {
		if i >= maxLoggedReasons {
			break
		}
		out = append(out, sanitizeLog(r))
	}
	return out
}

// validChallengeID restricts the challenge ID to a conservative charset: it
// is spliced into a URL path, so slashes, dots-only segments, '?', '#', '%'
// and whitespace must never be accepted.
func validChallengeID(id string) bool {
	if id == "" || len(id) > maxChallengeIDLen {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

func parseEvalResponse(raw []byte) (*evalResponse, error) {
	var resp evalResponse
	if err := decodeStrict(raw, &resp); err != nil {
		return nil, err
	}
	switch resp.Decision {
	case "allow", "alert", "deny":
	case "challenge":
		if resp.Challenge == nil {
			return nil, fmt.Errorf("%w: challenge decision without challenge details", errMalformed)
		}
		if !validChallengeID(resp.Challenge.ID) {
			return nil, fmt.Errorf("%w: invalid challenge id", errMalformed)
		}
		if len(resp.Challenge.Methods) == 0 {
			return nil, fmt.Errorf("%w: challenge without methods", errMalformed)
		}
		hasTOTP := false
		for _, m := range resp.Challenge.Methods {
			if m == "totp" {
				hasTOTP = true
			}
		}
		if !hasTOTP {
			return nil, fmt.Errorf("%w: no supported challenge method", errMalformed)
		}
	default:
		return nil, fmt.Errorf("%w: unknown decision", errMalformed)
	}
	return &resp, nil
}

func parseVerifyResponse(raw []byte, wantID string) (*verifyResponse, error) {
	var resp verifyResponse
	if err := decodeStrict(raw, &resp); err != nil {
		return nil, err
	}
	if resp.Status == "" {
		return nil, fmt.Errorf("%w: verify response without status", errMalformed)
	}
	if resp.ID != "" && resp.ID != wantID {
		return nil, fmt.Errorf("%w: verify response for a different challenge", errMalformed)
	}
	return &resp, nil
}

func evaluate(ctx context.Context, cfg *config, req map[string]interface{}) (*evalResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	client := sdk.New(cfg.server, cfg.token, sdk.WithTimeout(cfg.timeout))
	raw, err := client.EvaluateAccess(ctx, body)
	if err != nil {
		return nil, err
	}
	return parseEvalResponse(raw)
}

// resolveChallenge prompts for and verifies a TOTP challenge. The decision
// must already have passed parseEvalResponse.
func resolveChallenge(ctx context.Context, cfg *config, decision *evalResponse) error {
	if decision == nil || decision.Challenge == nil || !validChallengeID(decision.Challenge.ID) {
		return errors.New("challenge missing or invalid")
	}
	id := decision.Challenge.ID

	code, err := promptTOTP(cfg)
	if err != nil {
		return err
	}
	body, err := buildVerifyBody(code)
	if err != nil {
		return errors.New("build verify request failed")
	}

	client := sdk.New(cfg.server, cfg.token, sdk.WithTimeout(cfg.timeout))
	raw, err := client.VerifyChallenge(ctx, id, body)
	if err != nil {
		return err
	}
	verified, err := parseVerifyResponse(raw, id)
	if err != nil {
		return err
	}
	if verified.Status != "approved" {
		logf("challenge rejected (status=%s)", sanitizeLog(verified.Status))
		return errors.New("challenge not approved")
	}
	logf("challenge approved")
	return nil
}

// promptTOTP asks for a 6-digit code. It prefers the PAM TTY (pam_exec
// passes it via PAM_TTY; the console is not otherwise wired through) and
// falls back to stdin/stdout. The TOTP secret file seam (OIAF_PAM_TOTP_FILE)
// is for automated testing and dev demos, not interactive use.
func promptTOTP(cfg *config) (string, error) {
	if cfg.totpFile != "" {
		secret, err := os.ReadFile(cfg.totpFile)
		if err != nil {
			return "", fmt.Errorf("read totp file: %w", err)
		}
		code, err := totp.GenerateCode(strings.TrimSpace(string(secret)), time.Now())
		if err != nil {
			return "", err
		}
		return code, nil
	}

	if tty := openTTY(cfg.tty); tty != nil {
		defer tty.Close()
		fmt.Fprintf(tty, "OIAF: enter your 6-digit TOTP code: ")
		fd := int(tty.Fd())
		var orig *term.State
		if term.IsTerminal(fd) {
			if s, err := term.GetState(fd); err == nil {
				orig = s
				_, _ = term.MakeRaw(fd)
			}
		}
		line, err := bufio.NewReader(tty).ReadString('\n')
		if orig != nil {
			term.Restore(fd, orig)
			fmt.Fprintln(tty)
		}
		if err != nil && err != io.EOF {
			return "", fmt.Errorf("read TOTP from %s: %w", tty.Name(), err)
		}
		code := strings.TrimSpace(line)
		if code == "" {
			return "", errors.New("no TOTP code provided")
		}
		return code, nil
	}

	// No TTY (non-interactive test/dev): stdin with echo left on.
	fmt.Fprintln(os.Stderr, "OIAF: enter your 6-digit TOTP code:")
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", err
		}
		return "", errors.New("no TOTP code on stdin")
	}
	code := strings.TrimSpace(scanner.Text())
	if code == "" {
		return "", errors.New("empty TOTP code")
	}
	return code, nil
}

func openTTY(path string) *os.File {
	if path == "" || path == "/dev/null" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	if fi, err := f.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		f.Close()
		return nil
	}
	return f
}

// run is the full helper flow; it returns the process exit code.
func run(ctx context.Context, cfg *config) int {
	if skipPAMTypes[os.Getenv("PAM_TYPE")] {
		return exitSuccess
	}

	if cfg.token == "" {
		logf("no adapter token configured (OIAF_ADAPTER_TOKEN); failing %s", mode(cfg.failOpen))
		return fail(cfg.failOpen)
	}

	decision, err := evaluate(ctx, cfg, buildRequest(cfg))
	if err != nil {
		if errors.Is(err, errMalformed) {
			// An answer we cannot trust is never grounds to fail open.
			logf("evaluate returned an invalid response: %v; failing closed", err)
			return exitSysErr
		}
		logf("evaluate failed: %v; failing %s", err, mode(cfg.failOpen))
		return fail(cfg.failOpen)
	}

	switch decision.Decision {
	case "allow":
		logf("allow (risk_score=%s, reasons=%q)", scoreString(decision.RiskScore), sanitizeReasons(decision.Reasons))
		return exitSuccess
	case "alert":
		logf("alert treated as allow (reasons=%q)", sanitizeReasons(decision.Reasons))
		return exitSuccess
	case "deny":
		logf("deny (risk_score=%s, reasons=%q)", scoreString(decision.RiskScore), sanitizeReasons(decision.Reasons))
		return exitAuthErr
	case "challenge":
		if err := resolveChallenge(ctx, cfg, decision); err != nil {
			logf("challenge failed: %v", err)
			return exitAuthErr
		}
		return exitSuccess
	default:
		// Unreachable after parseEvalResponse; kept as a fail-closed backstop.
		logf("unknown decision; failing closed")
		return exitSysErr
	}
}

func scoreString(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return strconv.FormatFloat(*p, 'f', -1, 64)
}

func mode(failOpen bool) string {
	if failOpen {
		return "OPEN (OIAF_PAM_FAIL_OPEN)"
	}
	return "closed"
}

func fail(failOpen bool) int {
	if failOpen {
		return exitSuccess
	}
	return exitSysErr
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		// Misconfiguration of the helper itself: deny (fail closed) and
		// let the underlying PAM stack (pam_unix) proceed.
		logf("config error: %v; failing closed", err)
		os.Exit(exitSysErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout+2*time.Second)
	defer cancel()
	// pam_exec may run the helper in its own session; ignore signals so a
	// terminal hang (Ctrl+C on the console) does not kill logins mid-way.
	signal.Ignore(os.Interrupt)

	os.Exit(run(ctx, cfg))
}
