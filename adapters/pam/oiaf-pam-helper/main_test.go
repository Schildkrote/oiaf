// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withPAMEnv sets the PAM environment a pam_exec invocation would carry,
// plus OIAF connection settings pointed at the given server.
func withPAMEnv(t *testing.T, serverURL string) {
	t.Helper()
	t.Setenv("PAM_USER", "alice")
	t.Setenv("PAM_SERVICE", "sshd")
	t.Setenv("PAM_TYPE", "auth")
	t.Setenv("PAM_RHOST", "")
	t.Setenv("PAM_TTY", "")
	t.Setenv("OIAF_SERVER", serverURL)
	t.Setenv("OIAF_ADAPTER_TOKEN", "test-adapter-token")
	t.Setenv("OIAF_PAM_TIMEOUT", "2")
	t.Setenv("OIAF_PAM_FAIL_OPEN", "")
	t.Setenv("OIAF_PAM_TOTP_FILE", "")
}

func testConfig(t *testing.T, serverURL string) *config {
	t.Helper()
	withPAMEnv(t, serverURL)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	return cfg
}

func newTestServer(t *testing.T, evaluateBody string, verifyBody string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/access/evaluate":
			fmt.Fprint(w, evaluateBody)
		case strings.HasPrefix(r.URL.Path, "/v1/challenge/") && strings.HasSuffix(r.URL.Path, "/verify"):
			fmt.Fprint(w, verifyBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestRunAllows(t *testing.T) {
	srv := newTestServer(t, `{"request_id":"r1","decision":"allow","risk_score":10,"reasons":["policy allow"]}`, "")
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	if code := run(context.Background(), cfg); code != exitSuccess {
		t.Fatalf("expected exit 0, got %d", code)
	}
}

func TestRunDenies(t *testing.T) {
	srv := newTestServer(t, `{"request_id":"r2","decision":"deny","risk_score":90,"reasons":["risk"]}`, "")
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	if code := run(context.Background(), cfg); code != exitAuthErr {
		t.Fatalf("expected exit 7, got %d", code)
	}
}

func TestRunAlertIsAllow(t *testing.T) {
	srv := newTestServer(t, `{"request_id":"r3","decision":"alert","risk_score":40,"reasons":["odd-hour"]}`, "")
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	if code := run(context.Background(), cfg); code != exitSuccess {
		t.Fatalf("expected exit 0 for alert, got %d", code)
	}
}

func TestRunChallengeApproved(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	totpFile := filepath.Join(t.TempDir(), "totp-secret")
	if err := os.WriteFile(totpFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	approve := true
	var verifyCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/access/evaluate":
			fmt.Fprint(w, `{"request_id":"r4","decision":"challenge","risk_score":50,"reasons":["policy"],`+
				`"challenge":{"id":"ch-1","methods":["totp"],"expires_at":"2026-01-01T00:00:00Z"}}`)
		case strings.HasSuffix(r.URL.Path, "/verify"):
			verifyCalls++
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["method"] != "totp" || body["code"] == "" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":"bad verify body"}`)
				return
			}
			status := "approved"
			if !approve {
				status = "failed"
			}
			fmt.Fprintf(w, `{"id":"ch-1","status":"%s"}`, status)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := testConfig(t, srv.URL)
	cfg.totpFile = totpFile
	if code := run(context.Background(), cfg); code != exitSuccess {
		t.Fatalf("expected exit 0 for approved challenge, got %d", code)
	}
	if verifyCalls != 1 {
		t.Fatalf("expected 1 verify call, got %d", verifyCalls)
	}
}

func TestRunChallengeRejected(t *testing.T) {
	totpFile := filepath.Join(t.TempDir(), "totp-secret")
	if err := os.WriteFile(totpFile, []byte("JBSWY3DPEHPK3PXP"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(t,
		`{"request_id":"r5","decision":"challenge","risk_score":50,"challenge":{"id":"ch-2","methods":["totp"]}}`,
		`{"id":"ch-2","status":"failed"}`)
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	cfg.totpFile = totpFile
	if code := run(context.Background(), cfg); code != exitAuthErr {
		t.Fatalf("expected exit 7 for rejected challenge, got %d", code)
	}
}

func TestRunFailClosedWhenServerDown(t *testing.T) {
	srv := newTestServer(t, `{"decision":"allow"}`, "")
	srv.Close() // server is up at test time; now down
	cfg := testConfig(t, srv.URL)
	if code := run(context.Background(), cfg); code != exitSysErr {
		t.Fatalf("expected fail-closed exit 8, got %d", code)
	}
}

func TestRunFailOpenWhenServerDown(t *testing.T) {
	srv := newTestServer(t, `{"decision":"allow"}`, "")
	srv.Close()
	cfg := testConfig(t, srv.URL)
	t.Setenv("OIAF_PAM_FAIL_OPEN", "true")
	cfg.failOpen = true
	if code := run(context.Background(), cfg); code != exitSuccess {
		t.Fatalf("expected fail-open exit 0, got %d", code)
	}
}

func TestRunNoTokenFailsClosed(t *testing.T) {
	withPAMEnv(t, "http://127.0.0.1:1")
	t.Setenv("OIAF_ADAPTER_TOKEN", "")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	cfg.failOpen = false
	if code := run(context.Background(), cfg); code != exitSysErr {
		t.Fatalf("expected exit 8 without token, got %d", code)
	}
}

func TestRunSkipsNonAuthPAMTypes(t *testing.T) {
	withPAMEnv(t, "http://127.0.0.1:1") // server never used
	t.Setenv("PAM_TYPE", "session")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if code := run(context.Background(), cfg); code != exitSuccess {
		t.Fatalf("expected exit 0 for session PAM type, got %d", code)
	}
}

func TestLoadConfigMissingUser(t *testing.T) {
	t.Setenv("PAM_USER", "")
	t.Setenv("PAM_SERVICE", "sshd")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error when PAM_USER is empty")
	}
}

func TestBuildRequestSudoIsHighSensitivity(t *testing.T) {
	cfg := &config{user: "alice", service: "sudo"}
	req := buildRequest(cfg)
	res, _ := req["resource"].(map[string]interface{})
	if res["sensitivity"] != "high" {
		t.Fatalf("expected high sensitivity for sudo, got %v", res["sensitivity"])
	}
	if res["name"] != "sudo" {
		t.Fatalf("expected resource name sudo, got %v", res["name"])
	}
}

func TestBuildRequestDefaultMedium(t *testing.T) {
	cfg := &config{user: "alice", service: "sshd"}
	req := buildRequest(cfg)
	res, _ := req["resource"].(map[string]interface{})
	if res["sensitivity"] != "medium" {
		t.Fatalf("expected medium sensitivity for sshd, got %v", res["sensitivity"])
	}
	ident, _ := req["identity"].(map[string]interface{})
	if ident["username"] != "alice" {
		t.Fatalf("expected username alice, got %v", ident["username"])
	}
}

func TestBuildRequestForwardsGroups(t *testing.T) {
	cfg := &config{user: "alice", service: "ssh", groups: []string{"users", "Admins"}}
	req := buildRequest(cfg)
	ident, _ := req["identity"].(map[string]interface{})
	groups, ok := ident["groups"].([]string)
	if !ok {
		t.Fatalf("expected groups in identity, got %T", ident["groups"])
	}
	if len(groups) != 2 || groups[0] != "users" || groups[1] != "Admins" {
		t.Fatalf("unexpected groups: %v", groups)
	}
}

func TestBuildRequestOmitsGroupsWhenUnknown(t *testing.T) {
	cfg := &config{user: "alice", service: "ssh"}
	req := buildRequest(cfg)
	ident, _ := req["identity"].(map[string]interface{})
	if _, ok := ident["groups"]; ok {
		t.Fatal("expected no groups key when groups are unknown")
	}
}

func TestLoadConfigParsesGroups(t *testing.T) {
	t.Setenv("PAM_USER", "alice")
	t.Setenv("PAM_SERVICE", "ssh")
	t.Setenv("OIAF_PAM_GROUPS", "users, Admins ,dev")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	want := []string{"users", "Admins", "dev"}
	if len(cfg.groups) != len(want) {
		t.Fatalf("expected %v, got %v", want, cfg.groups)
	}
	for i := range want {
		if cfg.groups[i] != want[i] {
			t.Fatalf("expected %v, got %v", want, cfg.groups)
		}
	}
}

func TestOpenTTYIgnoresNull(t *testing.T) {
	if f := openTTY("/dev/null"); f != nil {
		f.Close()
		t.Fatal("expected nil for /dev/null")
	}
	if f := openTTY(""); f != nil {
		f.Close()
		t.Fatal("expected nil for empty path")
	}
}

func TestBuildVerifyBodyEscapesQuotesAndControlChars(t *testing.T) {
	codes := []string{
		`123456`,
		`12"34`,
		`1","method":"push","x":"`,
		"12\\34",
		"12\n34\r\t\x00\x1f",
		"12\u2028\u2029é",
		`</script>`,
	}
	for _, code := range codes {
		body, err := buildVerifyBody(code)
		if err != nil {
			t.Fatalf("buildVerifyBody(%q): %v", code, err)
		}
		var got map[string]interface{}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("body for %q is not valid JSON: %v (%s)", code, err, body)
		}
		if len(got) != 2 || got["method"] != "totp" || got["code"] != code {
			t.Fatalf("body for %q decoded to %v", code, got)
		}
	}
}

// A hostile code must reach the server as exactly one "code" value.
func TestResolveChallengeSendsMarshaledCode(t *testing.T) {
	hostile := "12\"34\n,\"method\":\"push\""
	var gotRaw []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRaw, _ = io.ReadAll(r.Body)
		fmt.Fprint(w, `{"id":"ch-9","status":"failed"}`)
	}))
	defer srv.Close()

	cfg := testConfig(t, srv.URL)
	// Feed the code through stdin (no TTY configured).
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pw.WriteString(hostile + "\n"); err != nil {
		t.Fatal(err)
	}
	pw.Close()
	oldStdin := os.Stdin
	os.Stdin = pr
	defer func() { os.Stdin = oldStdin; pr.Close() }()

	d := &evalResponse{Decision: "challenge", Challenge: &challengeInfo{ID: "ch-9", Methods: []string{"totp"}}}
	_ = resolveChallenge(context.Background(), cfg, d)

	var got map[string]string
	if err := json.Unmarshal(gotRaw, &got); err != nil {
		t.Fatalf("server received invalid JSON %q: %v", gotRaw, err)
	}
	// Stdin is line based, so the code is the part before the newline.
	if got["method"] != "totp" || got["code"] != "12\"34" || len(got) != 2 {
		t.Fatalf("unexpected body: %v", got)
	}
}

func TestRunMalformedEvaluateResponsesFailClosed(t *testing.T) {
	bodies := map[string]string{
		"empty":             ``,
		"not json":          `<html>oops</html>`,
		"null":              `null`,
		"array":             `[]`,
		"trailing data":     `{"decision":"allow"} {"decision":"allow"}`,
		"missing decision":  `{"request_id":"x"}`,
		"unknown decision":  `{"decision":"maybe"}`,
		"wrong type":        `{"decision":true}`,
		"empty decision":    `{"decision":""}`,
		"upper case":        `{"decision":"ALLOW"}`,
		"bad reasons type":  `{"decision":"allow","reasons":"nope"}`,
		"bad score type":    `{"decision":"allow","risk_score":"high"}`,
		"challenge no info": `{"decision":"challenge"}`,
		"challenge no id":   `{"decision":"challenge","challenge":{"methods":["totp"]}}`,
		"challenge bad id":  `{"decision":"challenge","challenge":{"id":"../x?y#z","methods":["totp"]}}`,
		"challenge no meth": `{"decision":"challenge","challenge":{"id":"ch-1"}}`,
		"challenge push":    `{"decision":"challenge","challenge":{"id":"ch-1","methods":["push"]}}`,
		"challenge meth ty": `{"decision":"challenge","challenge":{"id":"ch-1","methods":[1]}}`,
	}
	for name, body := range bodies {
		for _, failOpen := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/failopen=%v", name, failOpen), func(t *testing.T) {
				srv := newTestServer(t, body, "")
				defer srv.Close()
				cfg := testConfig(t, srv.URL)
				cfg.failOpen = failOpen
				code := run(context.Background(), cfg)
				if code == exitSuccess {
					t.Fatalf("malformed response %q must not succeed", body)
				}
			})
		}
	}
}

func TestRunMalformedVerifyResponsesDeny(t *testing.T) {
	totpFile := filepath.Join(t.TempDir(), "totp-secret")
	if err := os.WriteFile(totpFile, []byte("JBSWY3DPEHPK3PXP"), 0o600); err != nil {
		t.Fatal(err)
	}
	eval := `{"decision":"challenge","challenge":{"id":"ch-3","methods":["totp"]}}`
	bodies := map[string]string{
		"empty":        ``,
		"not json":     `approved`,
		"no status":    `{"id":"ch-3"}`,
		"status type":  `{"id":"ch-3","status":true}`,
		"wrong id":     `{"id":"ch-OTHER","status":"approved"}`,
		"pending":      `{"id":"ch-3","status":"pending"}`,
		"case":         `{"id":"ch-3","status":"APPROVED"}`,
		"trailing":     `{"id":"ch-3","status":"failed"}{"status":"approved"}`,
		"array":        `[{"status":"approved"}]`,
		"nested only":  `{"challenge":{"status":"approved"}}`,
		"null":         `null`,
		"id wrong typ": `{"id":3,"status":"approved"}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			srv := newTestServer(t, eval, body)
			defer srv.Close()
			cfg := testConfig(t, srv.URL)
			cfg.totpFile = totpFile
			cfg.failOpen = true // must not matter for a challenge outcome
			if code := run(context.Background(), cfg); code != exitAuthErr {
				t.Fatalf("expected exit 7 for verify body %q, got %d", body, code)
			}
		})
	}
}

func TestRunVerifyServerErrorDenies(t *testing.T) {
	totpFile := filepath.Join(t.TempDir(), "totp-secret")
	if err := os.WriteFile(totpFile, []byte("JBSWY3DPEHPK3PXP"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/access/evaluate" {
			fmt.Fprint(w, `{"decision":"challenge","challenge":{"id":"ch-4","methods":["totp"]}}`)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":"boom"}`)
	}))
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	cfg.totpFile = totpFile
	if code := run(context.Background(), cfg); code != exitAuthErr {
		t.Fatalf("expected exit 7, got %d", code)
	}
}

func TestValidChallengeID(t *testing.T) {
	good := []string{"ch-1", "abc_DEF-123", "0b1c2d3e-aaaa-bbbb-cccc-ddddeeeeffff"}
	bad := []string{"", "a/b", "..", "a b", "a?b", "a#b", "a%2fb", "a\nb", "é", strings.Repeat("a", maxChallengeIDLen+1)}
	for _, id := range good {
		if !validChallengeID(id) {
			t.Errorf("expected %q valid", id)
		}
	}
	for _, id := range bad {
		if validChallengeID(id) {
			t.Errorf("expected %q invalid", id)
		}
	}
}

// Server-supplied strings and the TOTP code/token must not reach stderr
// unsanitised or at all.
func TestLogsDoNotLeakSecretsOrControlChars(t *testing.T) {
	secret := "SECRET-TOTP-CODE-SHOULD-NOT-APPEAR"
	srv := newTestServer(t,
		`{"decision":"deny","risk_score":1,"reasons":["bad\u001b[31mred\nforged line"]}`, "")
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	cfg.token = secret

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	code := run(context.Background(), cfg)
	w.Close()
	os.Stderr = oldStderr
	out, _ := io.ReadAll(r)

	if code != exitAuthErr {
		t.Fatalf("expected exit 7, got %d", code)
	}
	if strings.Contains(string(out), secret) {
		t.Fatalf("token leaked into logs: %q", out)
	}
	if strings.ContainsAny(string(out), "\x1b") || strings.Count(string(out), "\n") != 1 {
		t.Fatalf("control characters leaked into logs: %q", out)
	}
}

func TestParseErrorsDoNotEchoBody(t *testing.T) {
	_, err := parseEvalResponse([]byte(`{"decision":"allow","reasons":"TOPSECRET-VALUE"}`))
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "TOPSECRET-VALUE") {
		t.Fatalf("error echoed body: %v", err)
	}
	if !errors.Is(err, errMalformed) {
		t.Fatalf("expected errMalformed, got %v", err)
	}
}
