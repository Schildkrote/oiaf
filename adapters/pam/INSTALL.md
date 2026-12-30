# OIAF PAM helper — packaging for Linux hosts

Two separate concerns, two separate artifacts:

| Artifact | What it is | Where it runs |
|---|---|---|
| `oiaf-pam-helper` | a **PAM hook binary** invoked by `pam_exec.so` per auth attempt | the client host (sshd/sudo/login target), installed to `/usr/local/bin/oiaf-pam-helper` |
| `oiafd.service` | a **systemd unit** for the OIAF core | the OIAF server host (may be the same machine) |

The PAM helper is **not** a daemon — it has no systemd unit of its own. The
client installer (`make install-pam` or
`sudo bash adapters/pam/oiaf-pam-install.sh <helper-binary>`) installs the
helper, a root-only exec wrapper (`/usr/local/bin/oiaf-pam-exec`), and a
fail-closed PAM fragment (`/etc/pam.d/oiaf-pam.conf`). Credentials live only
in `/etc/oiaf/pam-env` (root:root, mode 0600); neither the wrapper nor the
PAM fragment contains them.

## Quick start (server host)

```bash
# from the repo root
sudo make install-server   # oiafd + oiafctl to /usr/local/bin, oiaf user, unit, env template
# Tokens: oiafd generates .oiaf/{admin-token,adapter-token} on first start
# (under its working directory /var/lib/oiaf) or you can set
# OIAF_ADMIN_TOKEN / OIAF_ADAPTER_TOKEN in /etc/oiaf/oiafd.env.
# To use an explicit token, edit /etc/oiaf/oiafd.env (0640 root:oiaf) and
# enable EnvironmentFile= in /etc/systemd/system/oiafd.service, then
# daemon-reload below. Copy the adapter token to /etc/oiaf/pam-env on the
# client host out of band; never put it in this repo or in shell history.
sudo systemctl daemon-reload
sudo systemctl enable --now oiafd
curl -s http://127.0.0.1:8080/healthz
```

`make install-server` builds the binaries, installs `oiafd` and `oiafctl` to
`/usr/local/bin/`, creates the `oiaf` system user and `/var/lib/oiaf`, installs
the env template to `/etc/oiaf/oiafd.env`, installs
`deploy/systemd/oiafd.service` to `/etc/systemd/system/`, and runs
`systemctl daemon-reload` and `systemctl enable oiafd`. Start it with
`sudo systemctl start oiafd` (the target prints the same reminder).

## Quick start (client host)

The installer refuses to run until `/etc/oiaf/pam-env` already exists as a
regular, non-symlink, root-owned file with mode **0600** and real
`OIAF_SERVER` (`http://` or `https://`) and `OIAF_ADAPTER_TOKEN` values. It
never creates that file, never prints the token, and refuses placeholders
such as `<token>`, `__FILL_ME__`, `changeme`, or `example`. It also refuses
`OIAF_PAM_FAIL_OPEN=true` because it only installs the fail-closed hook.

```bash
# 1) build the helper (from the repo root on the target host, or build
#    elsewhere and copy the binary to the target).
make build
# If copying from another machine:
#   scp bin/oiaf-pam-helper target:/tmp/oiaf-pam-helper
#   on target: sudo chown root:root /tmp/oiaf-pam-helper
#              sudo chmod 0755 /tmp/oiaf-pam-helper
# The production installer requires the source helper to be root-owned and
# not group/other-writable.

# 2) on the target: provision /etc/oiaf/pam-env FIRST (root:root, mode 0600).
#    Read the adapter token from the server out of band (for example from
#    /var/lib/oiaf/.oiaf/adapter-token owned by the oiaf service user, or the
#    OIAF_ADAPTER_TOKEN set in /etc/oiaf/oiafd.env). Do not leave a
#    placeholder here: the installer will reject it.
sudo install -d -o root -g root -m 0750 /etc/oiaf
sudo install -o root -g root -m 0600 /dev/null /etc/oiaf/pam-env
sudo "${EDITOR:-vi}" /etc/oiaf/pam-env   # or edit with your provisioning tool
# contents:
#   OIAF_SERVER=https://oiaf.example.internal:8443
#   OIAF_ADAPTER_TOKEN=<real adapter token>
# Optional keys:
#   OIAF_PAM_TIMEOUT=5
#   OIAF_PAM_GROUPS=Admins,Operators
# Keep OIAF_PAM_FAIL_OPEN=false (or unset); the installer rejects true.

# 3) from the repo checkout on the target:
sudo make install-pam
# Equivalent manual flow: it preflight-validates /etc/oiaf/pam-env, builds,
# installs bin/oiaf-pam-helper root-owned to /usr/local/bin/, then runs:
#   sudo bash adapters/pam/oiaf-pam-install.sh /usr/local/bin/oiaf-pam-helper
```

The installer validates the config and helper, installs
`/usr/local/bin/oiaf-pam-helper` (0755 root:root) and
`/usr/local/bin/oiaf-pam-exec` (0755 root:root), backs up any existing
`/etc/pam.d/oiaf-pam.conf`, and writes the fail-closed fragment. It does not
edit `/etc/pam.d/sshd` (or any service file). After it finishes, add the
`@include` **above** the existing auth stack yourself:

```
# /etc/pam.d/sshd
@include oiaf-pam.conf
auth required pam_unix.so
...
```

## Installed files and wrapper behavior

| Path | Mode | Purpose |
|---|---|---|
| `/etc/oiaf/pam-env` | 0600 root:root | Operator-provisioned `OIAF_SERVER`, `OIAF_ADAPTER_TOKEN`, optional `OIAF_PAM_TIMEOUT` / `OIAF_PAM_GROUPS`. Never created by the installer. |
| `/usr/local/bin/oiaf-pam-helper` | 0755 root:root | The PAM hook binary. Not invoked directly from `/etc/pam.d/*`. |
| `/usr/local/bin/oiaf-pam-exec` | 0755 root:root | Wrapper that sources `/etc/oiaf/pam-env` and execs the helper. Contains no credentials. |
| `/etc/pam.d/oiaf-pam.conf` | 0644 root:root | Fail-closed `pam_exec.so` fragment. Loaded via `@include`. |

`/usr/local/bin/oiaf-pam-exec` is:

```sh
#!/bin/sh
set -eu
set -a
. /etc/oiaf/pam-env
set +a
exec /usr/local/bin/oiaf-pam-helper "$@"
```

The fragment installed at `/etc/pam.d/oiaf-pam.conf` is:

```
# OIAF PAM hook (loaded via @include from /etc/pam.d/<service>).
# /usr/local/bin/oiaf-pam-exec loads /etc/oiaf/pam-env (0600) and execs the
# helper; no credentials live in the wrapper or in this fragment.
# Fail-closed: helper, system and auth errors fail the auth stack. The
# ignore=ignore control permits only PAM_IGNORE, including pam_exec's
# documented setcred result; the helper never exits with PAM_IGNORE status 25.
# All other non-success results still fail closed.
auth [success=ok ignore=ignore default=die] pam_exec.so expose_authtok /usr/local/bin/oiaf-pam-exec
```

Older `default=ignore` examples (or pointing `pam_exec.so` directly at
`oiaf-pam-helper`) are fail-open and must not be used. The selective
`ignore=ignore` control permits only `PAM_IGNORE` — notably `pam_exec`'s
documented `setcred` result — while helper errors (`PAM_SYSTEM_ERR`),
authentication denials (`PAM_AUTH_ERR`), conversation errors, and malformed
responses all fail the stack.

## Staging / dry run

To prove the installer's layout and refusals without touching the host:

```bash
bash adapters/pam/oiaf-pam-install.sh --staging-root /tmp/oiaf-stage /path/to/oiaf-pam-helper
# --staging-root uses existing DIR and writes only <DIR>/etc and <DIR>/usr/local
```

Staging still requires `<DIR>/etc/oiaf/pam-env` as a regular non-symlink file
mode 0600 with real values. The unit tests
(`adapters/pam/oiaf-pam-helper/installer_test.go`) exercise these staged
paths, refusals, and backup behavior; they do not certify sshd/PAM behavior.

## Backup and rollback

Before replacing an existing `/etc/pam.d/oiaf-pam.conf`, the installer copies
it to `oiaf-pam.conf.bak.<timestamp>.<pid>` (with a numeric suffix on
collision) and prints the backup path. To roll back:

1. Keep a root shell open; removing the include is the fastest recovery.
2. Remove or comment out `@include oiaf-pam.conf` in `/etc/pam.d/sshd` (or
   sudo/login).
3. If you need the prior fragment back, copy the printed
   `/etc/pam.d/oiaf-pam.conf.bak.*` over `/etc/pam.d/oiaf-pam.conf`.
4. Test a login on a second session before closing the root shell.

The installer never edits `/etc/pam.d/<service>`; the `@include` line is your
manual change and the thing to undo first.

## Fail-closed and challenge behavior

- Evaluation transport/server failures return `PAM_SYSTEM_ERR` (8) and fail
  the auth stack. Setting `OIAF_PAM_FAIL_OPEN=true` is a documented helper
  escape hatch for audited rollouts only; the installer refuses to install a
  config with it enabled.
- Malformed, challenge-less, unrecognized, or wrong-type evaluation responses
  always fail closed (`PAM_SYSTEM_ERR`) **even if** evaluation fail-open is
  enabled.
- A `challenge` decision must list `totp`; the helper prompts for a 6-digit
  code on `PAM_TTY` (stdin fallback when no TTY), sends
  `{"method":"totp","code":...}` to `/v1/challenge/{id}/verify`, and allows
  only on `status:"approved"`. Invalid codes, a missing/mismatched challenge
  id, malformed verify responses, or a verify transport error always return
  `PAM_AUTH_ERR` (7) — challenge verification fails closed regardless of
  `OIAF_PAM_FAIL_OPEN`.
- Non-auth PAM types (`account`, `session`, `open_session`, `close_session`)
  pass through without an OIAF evaluation. Auth-phase helper failures still
  fail the stack under the installed fragment.
- The helper reads PAM env vars but does not forward or parse the PAM
  authtok; SSH password+TOTP on a shared stdin conversation is not resolved
  and is not certified.

## Verification: helper E2E vs live sshd/PAM gate

Helper-only E2E (`make e2e`, steps 11–14, and the offline checks in
`adapters/pam/oiaf-pam-field-test.sh`) exercises allow/challenge/deny and
fail-closed/fail-open decision mapping by invoking the helper directly. It
does **not** exercise a real sshd or PAM stack. `oiaf-pam-field-test.sh`
requires a test user and only queries the installed helper; its live step is
a manual prompt, not an automated PAM test, and it is not a substitute for
the live gate.

The live, isolated Linux gate is:

```bash
test/live-pam/run.sh
```

It builds a throwaway Docker image from a staged temp context and runs it
with `--network none`. Inside the container it starts a throwaway OIAF server,
creates a TOTP-enrolled identity, runs the installer against a root-only
`/etc/oiaf/pam-env`, writes an isolated `/etc/pam.d/sshd` that uses
`@include oiaf-pam.conf` plus `pam_permit.so` as the sole other factor, and
starts a real `sshd` with `AuthenticationMethods keyboard-interactive` and
password/pubkey disabled. It asserts the **keyboard-interactive, TOTP-only
SSH path**: wrong TOTP is rejected, correct TOTP logs in, and the OIAF audit
log correlates `challenge.failed`, `challenge.verified`, and
`access.evaluate` for `sshd`. It prints `LIVE_PAM_SSHD_OK ...` on success. The
gate is reproducible with the command above on any Docker host; its verified
scope is the TOTP-only Debian/OpenSSH `sshd` path.

Scope limits: this gate does **not** certify password-plus-TOTP
keyboard-interactive, `sudo`/`login` or other PAM services, a production host
layout, or third-party/live Okta integrations. Because `pam_permit.so` makes
OIAF the sole factor in that isolated sshd stack, it is not evidence for a
stacked password+TOTP deployment. Run it on a disposable host and treat
password-plus-TOTP as uncertified.

## PAM lockout warning

Misconfiguring PAM can lock all users — including root — out of the host.
Keep an open root shell while editing PAM config, test with a throwaway user
first, keep an out-of-band recovery path (console/single-user mode/a non-OIAF
admin account), and never edit PAM over the only SSH session you have. Start
with a single non-critical service such as `sshd` for a test group, and
monitor the helper's stderr and `journalctl -u oiafd` on the server side.
