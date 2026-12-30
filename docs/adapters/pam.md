# Linux PAM Adapter

**Status: Experimental**

The Linux PAM adapter adds OIAF-backed policy and MFA enforcement to Linux
logins, SSH, and sudo using the `pam_exec` approach.

## pam_exec Approach

- A PAM module invokes an external helper via `pam_exec.so`. The installed
  fragment calls a root-owned wrapper, `/usr/local/bin/oiaf-pam-exec`, which
  sources `/etc/oiaf/pam-env` (root:root, mode 0600) and execs
  `/usr/local/bin/oiaf-pam-helper`. Credentials live only in
  `/etc/oiaf/pam-env`; the wrapper and fragment contain none.
- The helper builds an `AccessRequest` from the PAM environment: `PAM_USER`
  as the person username, `PAM_SERVICE` as `resource.type`/`resource.name`
  (`sudo` is treated as high sensitivity), `protocol.name` = `pam`, and
  optional `OIAF_PAM_GROUPS` as identity groups. It reads `PAM_RHOST` and
  `PAM_TTY` but does not currently forward them, and calls
  `/v1/access/evaluate`.
- `allow`/`alert` exits 0; `deny` exits 7 (`PAM_AUTH_ERR`). On `challenge`
  (which must offer `totp`; push is not supported) the helper prompts for a
  6-digit TOTP code on the PAM TTY (stdin fallback), then calls
  `POST /v1/challenge/{id}/verify` with `{"method":"totp","code":...}` and
  allows only when `status` is `"approved"`.
- Helper failures exit 8 (`PAM_SYSTEM_ERR`) by default: transport/server
  errors, missing configuration, and missing adapter token fail closed.
  `OIAF_PAM_FAIL_OPEN=true` is a dangerous, audited-rollout-only escape hatch
  that allows transport/server errors; malformed, challenge-less,
  unrecognized, or wrong-type evaluation responses always fail closed, and
  every challenge/verify failure returns `PAM_AUTH_ERR` (7) even if
  `OIAF_PAM_FAIL_OPEN` is enabled.
- Non-auth PAM types (`account`, `session`, `open_session`, `close_session`)
  pass through without evaluation.
- PAM does not provide group membership; when a preceding module or wrapper
  exports groups, pass them via `OIAF_PAM_GROUPS` (comma-separated) for
  server-side group conditions.

Installed fragment at `/etc/pam.d/oiaf-pam.conf` (0644 root:root):

```
auth [success=ok ignore=ignore default=die] pam_exec.so expose_authtok /usr/local/bin/oiaf-pam-exec
```

Load it **above** the existing auth stack in the service you protect, for
example in `/etc/pam.d/sshd`:

```
@include oiaf-pam.conf
auth required pam_unix.so
...
```

The selective `ignore=ignore` control permits only `PAM_IGNORE` (including
`pam_exec`'s documented `setcred` result); the helper never exits with
`PAM_IGNORE` status 25, and all other non-success results fail the stack. Do
not use `default=ignore`, and do not point `pam_exec.so` directly at
`/usr/local/bin/oiaf-pam-helper` (the wrapper is required to load the
0600 env file).

The installer never edits `/etc/pam.d/<service>`. Before replacing an existing
`/etc/pam.d/oiaf-pam.conf` it backs it up to
`/etc/pam.d/oiaf-pam.conf.bak.<timestamp>.<pid>`. To roll back, keep a root
shell open, remove or comment out `@include oiaf-pam.conf` first, then
restore the backup fragment if needed.

## Installation and Configuration

Operator procedure: see [`adapters/pam/INSTALL.md`](https://github.com/Schildkrote/oiaf/blob/main/adapters/pam/INSTALL.md).

Server host: `sudo make install-server` then `sudo systemctl daemon-reload`
and `sudo systemctl enable --now oiafd`.

Client host: provision `/etc/oiaf/pam-env` (root:root, mode 0600) **before**
installing:

```
OIAF_SERVER=https://oiaf.example.internal:8443
OIAF_ADAPTER_TOKEN=<real adapter token>
# optional
OIAF_PAM_TIMEOUT=5
OIAF_PAM_GROUPS=Admins,Operators
# keep OIAF_PAM_FAIL_OPEN=false (or unset)
```

The installer validates `/etc/oiaf/pam-env` and refuses missing/symlink
files, wrong mode or owner, placeholders (e.g. `<token>`, `__FILL_ME__`,
`changeme`), non-`http(s)://` servers, and any enabled
`OIAF_PAM_FAIL_OPEN`. It only installs the fail-closed hook. It never creates
or prints credentials, refuses symlink destinations and group/other-writable
helpers, requires a root-owned helper in production, and installs:

| Path | Mode | Purpose |
|---|---|---|
| `/usr/local/bin/oiaf-pam-helper` | 0755 root:root | PAM hook binary |
| `/usr/local/bin/oiaf-pam-exec` | 0755 root:root | wrapper sourcing `/etc/oiaf/pam-env` |
| `/etc/pam.d/oiaf-pam.conf` | 0644 root:root | fail-closed `pam_exec` fragment |

`make install-pam` preflight-validates `/etc/oiaf/pam-env` with the same
rules, builds, installs the helper root-owned at `/usr/local/bin/`, and runs
the installer. For a dry run, use the installer's `--staging-root DIR` mode
(still requires a staged `DIR/etc/oiaf/pam-env`).

### Configuration reference

| Env / Flag | Description | Default |
|---|---|---|
| `OIAF_SERVER` | OIAF core base URL (`http://` or `https://`) | `http://127.0.0.1:8080` |
| `OIAF_ADAPTER_TOKEN` | Adapter bearer token | required |
| `OIAF_PAM_TIMEOUT` | Request timeout in seconds | `5` |
| `OIAF_PAM_FAIL_OPEN` | Allow on OIAF transport/server error (dangerous) | `false` |
| `OIAF_PAM_GROUPS` | Comma-separated groups to forward | (none) |
| `OIAF_PAM_TOTP_FILE` | File with TOTP secret (dev/test only) | (none) |

Keep timeouts short so a hung control plane does not wedge logins
indefinitely. The helper logs only to stderr and never records passwords,
TOTP codes, PAM authtok values, or adapter tokens.

## Warnings: Lockout Risk

- **A misconfigured PAM adapter can lock all users out of a host**, including
  root. This is the highest-risk adapter.
- Always keep an out-of-band recovery path (console, single-user mode, a
  non-OIAF admin account) and keep an open root shell while editing PAM files.
- Test on a disposable VM or container first, use `--staging-root` for a
  layout dry run, and use a throwaway user before a real account.
- Set a sensible timeout and keep the installed fail-closed fragment; do not
  weaken it to `default=ignore` for production. Roll out gradually (e.g., SSH
  for a test group before sudo everywhere), and never edit PAM over your only
  SSH session.
- Monitor for repeated PAM failures that could indicate lockout or attack
  (helper stderr and `journalctl -u oiafd` server-side).
- The helper does not resolve a shared stdin conversation carrying both an SSH
  password and a TOTP code; password-plus-TOTP keyboard-interactive is not
  certified. The installer/unit tests do not certify `sshd`/PAM behavior.

## Verification and Evidence

Helper-only tests prove decision mapping, not real PAM behavior:

- `go test ./adapters/pam/oiaf-pam-helper` (helper and staged installer
  tests).
- `make e2e` (`test/e2e/e2e.sh` steps 11–14): direct helper invocations for
  allow, TOTP challenge, deny, and unreachable-server fail-closed/fail-open.
- `adapters/pam/oiaf-pam-field-test.sh`: offline direct-helper checks plus a
  manual live prompt (`su - <user> ...`); it is not an automated PAM stack
  test and is not a substitute for the gate below.

Live isolated Linux gate:

```bash
test/live-pam/run.sh
```

This builds a staged Docker context and runs it with `--network none`.
Inside the container it starts a throwaway OIAF server, installs the reviewed
installer/wrapper against a 0600 root-only `/etc/oiaf/pam-env`, writes an
isolated `/etc/pam.d/sshd` using `@include oiaf-pam.conf` plus
`pam_permit.so` as the sole other factor, and starts a real `sshd` with
`AuthenticationMethods keyboard-interactive` and password/pubkey disabled. It
asserts the keyboard-interactive, TOTP-only SSH path: wrong TOTP is rejected,
correct TOTP is accepted, and the audit chain/events correlate
`challenge.failed`, `challenge.verified`, and `access.evaluate` for `sshd`.
The gate is reproducible with the command above on a Docker host with Linux
container support; its verified scope is the TOTP-only Debian/OpenSSH `sshd` path
(`debian:bookworm-slim` with `openssh-server`).

Scope limits: this gate does **not** certify password-plus-TOTP
keyboard-interactive, `sudo`/`login` or other PAM services, production host
configuration, or live Okta/third-party integrations; `pam_permit.so`
deliberately isolates OIAF as the sole factor in the isolated sshd stack.
