// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Tests for ../oiaf-pam-install.sh in --staging-root mode. They run
// unprivileged, never touch the real /etc or /usr/local, and never run the
// installer in production mode with a chance of succeeding. They only check
// file placement and content; they do NOT certify sshd/PAM behaviour. Live
// Linux integration remains a separate required gate.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const goodConfig = "OIAF_SERVER=https://oiaf.internal.test:8443\nOIAF_ADAPTER_TOKEN=tok_live_0123456789abcdef\n"

type stage struct {
	t      *testing.T
	root   string
	helper string
	script string
}

func newStage(t *testing.T) *stage {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	script, err := filepath.Abs("../oiaf-pam-install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("installer script missing: %v", err)
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(dir, "oiaf-pam-helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(helper, 0o755); err != nil {
		t.Fatal(err)
	}
	return &stage{t: t, root: root, helper: helper, script: script}
}

func (s *stage) path(rel string) string { return filepath.Join(s.root, rel) }

func (s *stage) writeConfig(content string, mode os.FileMode) string {
	s.t.Helper()
	dir := s.path("etc/oiaf")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.t.Fatal(err)
	}
	p := filepath.Join(dir, "pam-env")
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		s.t.Fatal(err)
	}
	return p
}

func (s *stage) run(args ...string) (string, error) {
	s.t.Helper()
	cmd := exec.Command("bash", append([]string{s.script}, args...)...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func (s *stage) install() (string, error) {
	return s.run("--staging-root", s.root, s.helper)
}

// snapshot lists every entry below dir with type, mode, and (for regular
// files) content, so two snapshots are equal only if nothing changed.
func snapshot(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		entry := rel + "|" + info.Mode().String()
		if info.Mode().IsRegular() {
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			entry += "|" + string(b)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			tgt, _ := os.Readlink(p)
			entry += "|->" + tgt
		}
		out = append(out, entry)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func equalSnap(a, b []string) bool {
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

// expectRefusal runs the installer and asserts it fails, prints no secret,
// and leaves the whole staging tree (and the helper source) untouched.
func (s *stage) expectRefusal(wantMsg string) {
	s.t.Helper()
	before := snapshot(s.t, s.root)
	beforeHelper := snapshot(s.t, filepath.Dir(s.helper))
	out, err := s.install()
	if err == nil {
		s.t.Fatalf("expected installer to refuse; output:\n%s", out)
	}
	if wantMsg != "" && !strings.Contains(out, wantMsg) {
		s.t.Fatalf("expected output to contain %q, got:\n%s", wantMsg, out)
	}
	if strings.Contains(out, "tok_live_0123456789abcdef") {
		s.t.Fatalf("installer leaked the token:\n%s", out)
	}
	if after := snapshot(s.t, s.root); !equalSnap(before, after) {
		s.t.Fatalf("failed preflight modified staging root:\nbefore=%q\nafter=%q", before, after)
	}
	if after := snapshot(s.t, filepath.Dir(s.helper)); !equalSnap(beforeHelper, after) {
		s.t.Fatal("failed preflight modified the helper source directory")
	}
}

func TestInstallerStagedValidInstall(t *testing.T) {
	s := newStage(t)
	cfg := s.writeConfig(goodConfig, 0o600)

	out, err := s.install()
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	if strings.Contains(out, "tok_live_0123456789abcdef") {
		t.Fatalf("installer printed the token:\n%s", out)
	}

	bin := s.path("usr/local/bin/oiaf-pam-helper")
	fi, err := os.Stat(bin)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("helper mode = %v, want 0755", fi.Mode().Perm())
	}
	want, _ := os.ReadFile(s.helper)
	got, _ := os.ReadFile(bin)
	if !bytes.Equal(want, got) {
		t.Fatal("installed helper content differs from source")
	}

	wrapperPath := s.path("usr/local/bin/oiaf-pam-exec")
	fi, err = os.Stat(wrapperPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("exec wrapper mode = %v, want 0755", fi.Mode().Perm())
	}
	wantWrapper := "#!/bin/sh\n" +
		"set -eu\n" +
		"set -a\n" +
		". /etc/oiaf/pam-env\n" +
		"set +a\n" +
		"exec /usr/local/bin/oiaf-pam-helper \"$@\"\n"
	wrapper, _ := os.ReadFile(wrapperPath)
	if string(wrapper) != wantWrapper {
		t.Fatalf("unexpected exec wrapper content:\n%s\nwant:\n%s", wrapper, wantWrapper)
	}
	if strings.Contains(string(wrapper), "tok_live_0123456789abcdef") ||
		strings.Contains(string(wrapper), "OIAF_ADAPTER_TOKEN") {
		t.Fatalf("exec wrapper contains credentials:\n%s", wrapper)
	}
	if !strings.Contains(string(wrapper), ". /etc/oiaf/pam-env") ||
		!strings.Contains(string(wrapper), "exec /usr/local/bin/oiaf-pam-helper \"$@\"") {
		t.Fatalf("exec wrapper does not load config and exec helper with arguments:\n%s", wrapper)
	}

	fragPath := s.path("etc/pam.d/oiaf-pam.conf")
	fi, err = os.Stat(fragPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("fragment mode = %v, want 0644", fi.Mode().Perm())
	}
	frag, _ := os.ReadFile(fragPath)
	var lines []string
	for _, l := range strings.Split(string(frag), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, strings.Join(strings.Fields(l), " "))
		}
	}
	wantLine := "auth [success=ok ignore=ignore default=die] pam_exec.so expose_authtok /usr/local/bin/oiaf-pam-exec"
	wantLines := []string{wantLine}
	if strings.Join(lines, "\n") != strings.Join(wantLines, "\n") {
		t.Fatalf("unexpected fragment lines:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(wantLines, "\n"))
	}
	if strings.Contains(string(frag), "pam_env") {
		t.Fatalf("fragment must not reference pam_env:\n%s", frag)
	}
	oldFailClosed := "auth [success=ok default=die] pam_exec.so expose_authtok /usr/local/bin/oiaf-pam-helper"
	if strings.Contains(strings.Join(lines, "\n"), oldFailClosed) {
		t.Fatalf("fragment must not use the old fail-closed line:\n%s", frag)
	}
	for _, l := range lines {
		if strings.Contains(l, "default=die") && !strings.Contains(l, "ignore=ignore") {
			t.Fatalf("fragment uses default=die without selective ignore=ignore: %q", l)
		}
		if strings.Contains(l, "pam_env") {
			t.Fatalf("fragment must not load pam_env: %q", l)
		}
	}
	// Staged paths must not leak into the fragment: it references real paths.
	if strings.Contains(string(frag), s.root) {
		t.Fatal("fragment contains the staging root")
	}
	// Config must be untouched.
	if b, _ := os.ReadFile(cfg); string(b) != goodConfig {
		t.Fatal("installer modified the config")
	}
	// No temp files left behind.
	for _, dir := range []string{"usr/local/bin", "etc/pam.d"} {
		ents, _ := os.ReadDir(s.path(dir))
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".oiaf-") {
				t.Fatalf("leftover temp file %s/%s", dir, e.Name())
			}
		}
	}
	// Both helper and wrapper must reference real paths, not the staging root.
	for name, content := range map[string]string{"helper": string(got), "wrapper": string(wrapper), "fragment": string(frag)} {
		if strings.Contains(content, s.root) {
			t.Fatalf("%s contains the staging root", name)
		}
	}
	// A real /etc fragment must not have been created by this test.
	if !strings.Contains(out, "Staged install complete") {
		t.Fatalf("expected staged-install message, got:\n%s", out)
	}
}

func TestInstallerReplacesExistingWrapper(t *testing.T) {
	s := newStage(t)
	s.writeConfig(goodConfig, 0o600)
	if err := os.MkdirAll(s.path("usr/local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	wrapperPath := s.path("usr/local/bin/oiaf-pam-exec")
	if err := os.WriteFile(wrapperPath, []byte("#!/bin/sh\nexit 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := s.install(); err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	fi, err := os.Stat(wrapperPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("exec wrapper mode = %v, want 0755", fi.Mode().Perm())
	}
	content, _ := os.ReadFile(wrapperPath)
	if strings.Contains(string(content), "exit 1") ||
		!strings.Contains(string(content), ". /etc/oiaf/pam-env") ||
		!strings.Contains(string(content), "exec /usr/local/bin/oiaf-pam-helper \"$@\"") {
		t.Fatalf("existing wrapper was not replaced:\n%s", content)
	}
	ents, _ := os.ReadDir(s.path("usr/local/bin"))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".oiaf-") {
			t.Fatalf("leftover temp file usr/local/bin/%s", e.Name())
		}
	}
}

func TestInstallerBacksUpExistingFragment(t *testing.T) {
	s := newStage(t)
	s.writeConfig(goodConfig, 0o600)
	if err := os.MkdirAll(s.path("etc/pam.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := "# previous fragment\nauth sufficient pam_permit.so\n"
	if err := os.WriteFile(s.path("etc/pam.d/oiaf-pam.conf"), []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if out, err := s.install(); err != nil {
			t.Fatalf("install %d failed: %v\n%s", i, err, out)
		}
	}
	ents, _ := os.ReadDir(s.path("etc/pam.d"))
	var backups []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "oiaf-pam.conf.bak.") {
			backups = append(backups, e.Name())
		}
	}
	if len(backups) != 2 {
		t.Fatalf("expected 2 backups (one per install), got %v", backups)
	}
	foundOld := false
	for _, b := range backups {
		content, _ := os.ReadFile(s.path("etc/pam.d/" + b))
		if string(content) == old {
			foundOld = true
		}
	}
	if !foundOld {
		t.Fatal("original fragment content was not preserved in any backup")
	}
	cur, _ := os.ReadFile(s.path("etc/pam.d/oiaf-pam.conf"))
	if strings.Contains(string(cur), "pam_permit") || !strings.Contains(string(cur), "pam_exec.so") {
		t.Fatalf("fragment was not replaced:\n%s", cur)
	}
}

func TestInstallerRefusesAbsentConfig(t *testing.T) {
	s := newStage(t)
	s.expectRefusal("does not exist")
	if _, err := os.Stat(s.path("etc/oiaf")); !os.IsNotExist(err) {
		t.Fatal("installer must not create the config dir when refusing")
	}
}

func TestInstallerRefusesPlaceholderToken(t *testing.T) {
	for _, tok := range []string{
		"__FILL_ME__", "", "<token>", "changeme", "CHANGE_ME", "replace-me",
		"your_token_here", "'__FILL_ME__'", "${OIAF_TOKEN}", "TODO", "xxxxxxxx",
	} {
		t.Run(tok, func(t *testing.T) {
			s := newStage(t)
			s.writeConfig("OIAF_SERVER=http://127.0.0.1:8080\nOIAF_ADAPTER_TOKEN="+tok+"\n", 0o600)
			s.expectRefusal("OIAF_ADAPTER_TOKEN")
		})
	}
}

func TestInstallerRefusesMissingOrCommentedToken(t *testing.T) {
	s := newStage(t)
	s.writeConfig("OIAF_SERVER=http://127.0.0.1:8080\n# OIAF_ADAPTER_TOKEN=tok_live_0123456789abcdef\n", 0o600)
	s.expectRefusal("OIAF_ADAPTER_TOKEN")
}

func TestInstallerRefusesMissingOrPlaceholderServer(t *testing.T) {
	cases := map[string]string{
		"missing":     "OIAF_ADAPTER_TOKEN=tok_live_0123456789abcdef\n",
		"placeholder": "OIAF_SERVER=<server-url>\nOIAF_ADAPTER_TOKEN=tok_live_0123456789abcdef\n",
		"empty":       "OIAF_SERVER=\nOIAF_ADAPTER_TOKEN=tok_live_0123456789abcdef\n",
		"no scheme":   "OIAF_SERVER=oiaf.corp.internal:8080\nOIAF_ADAPTER_TOKEN=tok_live_0123456789abcdef\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			s := newStage(t)
			s.writeConfig(content, 0o600)
			s.expectRefusal("OIAF_SERVER")
		})
	}
}

func TestInstallerRefusesFailOpenConfig(t *testing.T) {
	s := newStage(t)
	s.writeConfig(goodConfig+"OIAF_PAM_FAIL_OPEN=true\n", 0o600)
	s.expectRefusal("OIAF_PAM_FAIL_OPEN")
}

func TestInstallerRefusesBadConfigMode(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o640, 0o400, 0o666} {
		s := newStage(t)
		s.writeConfig(goodConfig, mode)
		s.expectRefusal("0600")
	}
}

func TestInstallerRefusesSymlinkConfig(t *testing.T) {
	s := newStage(t)
	real := filepath.Join(t.TempDir(), "real-env")
	if err := os.WriteFile(real, []byte(goodConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.path("etc/oiaf"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, s.path("etc/oiaf/pam-env")); err != nil {
		t.Fatal(err)
	}
	s.expectRefusal("symlink")
}

func TestInstallerRefusesBadHelper(t *testing.T) {
	t.Run("not executable", func(t *testing.T) {
		s := newStage(t)
		s.writeConfig(goodConfig, 0o600)
		if err := os.Chmod(s.helper, 0o644); err != nil {
			t.Fatal(err)
		}
		s.expectRefusal("not executable")
	})
	t.Run("missing", func(t *testing.T) {
		s := newStage(t)
		s.writeConfig(goodConfig, 0o600)
		s.helper = filepath.Join(filepath.Dir(s.helper), "nope")
		s.expectRefusal("not found")
	})
	t.Run("symlink", func(t *testing.T) {
		s := newStage(t)
		s.writeConfig(goodConfig, 0o600)
		link := filepath.Join(filepath.Dir(s.helper), "helper-link")
		if err := os.Symlink(s.helper, link); err != nil {
			t.Fatal(err)
		}
		s.helper = link
		s.expectRefusal("symlink")
	})
	t.Run("directory", func(t *testing.T) {
		s := newStage(t)
		s.writeConfig(goodConfig, 0o600)
		s.helper = filepath.Dir(s.helper)
		s.expectRefusal("not a regular file")
	})
	t.Run("world writable", func(t *testing.T) {
		s := newStage(t)
		s.writeConfig(goodConfig, 0o600)
		if err := os.Chmod(s.helper, 0o777); err != nil {
			t.Fatal(err)
		}
		s.expectRefusal("writable")
	})
}

func TestInstallerRefusesDestinationSymlinks(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("do not touch"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"fragment": "etc/pam.d/oiaf-pam.conf",
		"helper":   "usr/local/bin/oiaf-pam-helper",
		"wrapper":  "usr/local/bin/oiaf-pam-exec",
	}
	for name, rel := range cases {
		t.Run(name, func(t *testing.T) {
			s := newStage(t)
			s.writeConfig(goodConfig, 0o600)
			if err := os.MkdirAll(filepath.Dir(s.path(rel)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, s.path(rel)); err != nil {
				t.Fatal(err)
			}
			s.expectRefusal("symlink")
			if b, _ := os.ReadFile(victim); string(b) != "do not touch" {
				t.Fatal("symlink target was modified")
			}
		})
	}
	t.Run("dangling fragment", func(t *testing.T) {
		s := newStage(t)
		s.writeConfig(goodConfig, 0o600)
		if err := os.MkdirAll(s.path("etc/pam.d"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(t.TempDir(), "gone"), s.path("etc/pam.d/oiaf-pam.conf")); err != nil {
			t.Fatal(err)
		}
		s.expectRefusal("symlink")
	})
	t.Run("pam.d directory", func(t *testing.T) {
		s := newStage(t)
		s.writeConfig(goodConfig, 0o600)
		elsewhere := t.TempDir()
		if err := os.MkdirAll(s.path("etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, s.path("etc/pam.d")); err != nil {
			t.Fatal(err)
		}
		s.expectRefusal("symlink")
		if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
			t.Fatal("wrote through a symlinked pam.d")
		}
	})
	t.Run("wrapper parent directory", func(t *testing.T) {
		s := newStage(t)
		s.writeConfig(goodConfig, 0o600)
		elsewhere := t.TempDir()
		if err := os.MkdirAll(s.path("usr/local"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, s.path("usr/local/bin")); err != nil {
			t.Fatal(err)
		}
		s.expectRefusal("symlink")
		if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
			t.Fatal("wrote through a symlinked usr/local/bin")
		}
	})
}

func TestInstallerRefusesNonRegularWrapperDestination(t *testing.T) {
	s := newStage(t)
	s.writeConfig(goodConfig, 0o600)
	if err := os.MkdirAll(s.path("usr/local/bin/oiaf-pam-exec"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.expectRefusal("not a regular file")
}

func TestInstallerStagingRootValidation(t *testing.T) {
	s := newStage(t)
	cases := map[string][]string{
		"root slash":    {"--staging-root", "/", s.helper},
		"relative":      {"--staging-root", "relative/dir", s.helper},
		"nonexistent":   {"--staging-root", filepath.Join(t.TempDir(), "missing"), s.helper},
		"missing value": {"--staging-root"},
		"no helper":     {"--staging-root", s.root},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if out, err := s.run(args...); err == nil {
				t.Fatalf("expected failure, got:\n%s", out)
			}
		})
	}
}

// Production mode (no --staging-root) must refuse non-root callers before
// touching anything. Skipped when running as root so the test can never
// modify the real /etc.
func TestInstallerProductionRequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; production mode is never exercised from tests")
	}
	s := newStage(t)
	before := snapshot(t, s.root)
	out, err := s.run(s.helper)
	if err == nil {
		t.Fatalf("expected non-root production run to fail:\n%s", out)
	}
	if !strings.Contains(out, "run as root") {
		t.Fatalf("expected root requirement message, got:\n%s", out)
	}
	if !equalSnap(before, snapshot(t, s.root)) {
		t.Fatal("production refusal modified the filesystem")
	}
}
