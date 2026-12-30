# PAM Adapter

## Purpose

The PAM adapter integrates Linux/Unix authentication with OIAF. A small helper
binary (`oiaf-pam-helper`) is invoked through `pam_exec.so` during the auth
phase via a root-owned wrapper (`/usr/local/bin/oiaf-pam-exec`) that loads
`/etc/oiaf/pam-env`. It reads PAM environment variables, calls the OIAF core
to evaluate the access request, and exits with a status code that PAM
interprets as success or failure.

## Status

Experimental. The helper is implemented and covered by unit tests, the helper
E2E suite (`make e2e`, steps 11–14), and installer staging tests. The
reproducible isolated live Linux container gate (`test/live-pam/run.sh`)
exercises the keyboard-interactive, TOTP-only SSH path on a Debian/OpenSSH
`sshd`/PAM stack (`debian:bookworm-slim` with `openssh-server`) using the
reviewed installer and wrapper. Its verified scope is that TOTP-only
Debian/OpenSSH path; it does **not** certify password-plus-TOTP
keyboard-interactive, `sudo`/`login` or other PAM services, a production host
layout, or live Okta/third-party integrations.

**Installation** — see [INSTALL.md](INSTALL.md):
- server host: `make install-server` (systemd unit, `oiaf` system user,
  env template, hardened service)
- client host: provision `/etc/oiaf/pam-env` (root:root, 0600) first, then
  `make install-pam` (or `sudo bash adapters/pam/oiaf-pam-install.sh
  <helper>`). The installer validates the config, installs
  `/usr/local/bin/oiaf-pam-helper`, the root-owned wrapper
  `/usr/local/bin/oiaf-pam-exec`, and the fail-closed
  `/etc/pam.d/oiaf-pam.conf`. It never creates or prints credentials and
  does not edit `/etc/pam.d/<service>`.

> **WARNING: PAM lockout risk.** Misconfiguring PAM can lock all users —
> including root — out of the system. Always:
>
> - Test changes in a disposable VM or container first, and use the
>   installer's staging mode (`--staging-root`) to dry-run the layout.
> - Keep an open root shell while editing PAM config.
> - Keep an out-of-band recovery path (console/single-user mode, a non-OIAF
>   admin account) and test with a throwaway user first.
> - Add `@include oiaf-pam.conf` above the existing auth stack only in a
>   service you are prepared to recover; do not weaken the installed fragment
>   to `default=ignore` or point `pam_exec.so` directly at the helper.
> - Never edit PAM over the only SSH session you have.

## How it works

```
sshd/sudo/login --> pam_exec.so --> oiaf-pam-exec --> oiaf-pam-helper --> OIAF core
                                       |                     |
                             loads /etc/oiaf/pam-env       +--> exit 0 (allow) / non-zero (deny)
```

The helper:

1. Reads `PAM_USER`, `PAM_SERVICE`, `PAM_TYPE`, `PAM_RHOST`, `PAM_TTY`.
   Non-auth PAM types (`account`, `session`, `open_session`, `close_session`)
   pass through without an evaluation; missing `PAM_USER`/`PAM_SERVICE` fails
   closed as a configuration error (exit 8).
2. Builds an `AccessRequest` (`resource.type` = the PAM service, `sudo` is
   escalated to high sensitivity) and calls `/v1/access/evaluate` with the
   adapter bearer token.
3. Maps the decision to a PAM exit code:
   - `allow` / `alert` → `PAM_SUCCESS` (0)
   - `deny` → `PAM_AUTH_ERR` (7)
   - `challenge` → requires the `totp` method (no push), prompts for a
     6-digit TOTP code (on the PAM TTY, with a stdin fallback), verifies it
     via `/v1/challenge/{id}/verify`, then allows only on
     `status:"approved"`. Invalid codes, malformed responses, and verify
     errors all fail closed (`PAM_AUTH_ERR`, 7).
4. Fails **closed** (`PAM_SYSTEM_ERR`, 8) on transport/server errors and
   missing configuration unless `OIAF_PAM_FAIL_OPEN=true` is explicitly set
   (dangerous; use only for audited rollouts). The installer refuses to
   install a config with `OIAF_PAM_FAIL_OPEN` enabled. Malformed,
   challenge-less, unrecognized, or wrong-type evaluation responses always
   fail closed, and challenge verification always fails closed, regardless of
   the flag.

Group membership is not handed to PAM helpers by PAM itself. When known (e.g.
exported by a preceding module or wrapper), pass it via `OIAF_PAM_GROUPS`
(comma-separated) so group conditions can be evaluated server-side.

Installed fragment (loaded with `@include oiaf-pam.conf` above the existing
auth stack in `/etc/pam.d/sshd` or another service):

```
auth [success=ok ignore=ignore default=die] pam_exec.so expose_authtok /usr/local/bin/oiaf-pam-exec
```

The selective `ignore=ignore` control permits only `PAM_IGNORE` (including
`pam_exec`'s documented `setcred` result); the helper never exits with
`PAM_IGNORE` status 25, and every other non-success result — `PAM_SYSTEM_ERR`,
`PAM_AUTH_ERR`, conversation errors, malformed responses — fails the stack.

## Configuration

Credentials live only in `/etc/oiaf/pam-env` (root:root, mode 0600), sourced
by `/usr/local/bin/oiaf-pam-exec`. Neither the wrapper nor the PAM fragment
contains credentials.

| Env / Flag           | Description                              | Default               |
|----------------------|------------------------------------------|-----------------------|
| `OIAF_SERVER`        | OIAF core base URL                       | `http://127.0.0.1:8080` |
| `OIAF_ADAPTER_TOKEN` | Adapter bearer token                     | required              |
| `OIAF_PAM_TIMEOUT`   | Request timeout in seconds               | `5`                   |
| `OIAF_PAM_FAIL_OPEN` | Allow on OIAF error (dangerous; installer refuses enabled) | `false` |
| `OIAF_PAM_GROUPS`    | Comma-separated groups to forward        | (none)                |
| `OIAF_PAM_TOTP_FILE` | File with the TOTP secret (dev/test only)| (none)                |

## Security considerations

- Default to fail-closed; fail-open should be an explicit, audited choice and
  is not installed by the installer.
- The helper never logs passwords, TOTP codes, PAM authtok values, or adapter
  tokens. Keep `/etc/oiaf/pam-env` mode 0600 root:root and the wrapper/helper
  root-owned 0755.
- Protect the adapter token; it grants access-evaluation rights.
- Keep timeouts short to avoid hanging interactive logins indefinitely.
- The helper does not resolve a shared stdin conversation carrying both an SSH
  password and a TOTP code; password-plus-TOTP keyboard-interactive is not
  certified.

## Verification

- Helper-only: `go test ./adapters/pam/oiaf-pam-helper`, `make e2e` steps
  11–14, and the offline checks in `adapters/pam/oiaf-pam-field-test.sh`.
  These invoke the helper directly and do not prove real `sshd`/PAM behavior;
  the field-test script's live prompt is manual.
- Live isolated Linux gate: `test/live-pam/run.sh` (Docker, `--network none`).
  Inside a throwaway container it runs the installer and wrapper, starts a
  real `sshd` with `@include oiaf-pam.conf` plus `pam_permit.so`
  (deliberately isolating OIAF as the sole factor), and verifies wrong TOTP
  is rejected, correct TOTP is accepted, and the OIAF audit log correlates
  the challenge/access events. It does not certify password-plus-TOTP,
  other PAM services, or live integrations.

## Roadmap

- [x] Read PAM env vars and build AccessRequest
- [x] Call OIAF evaluate and map decision to exit code
- [x] Interactive TOTP challenge via PAM TTY (stdin fallback)
- [x] Fail-open/fail-closed policy flag
- [x] Packaging (systemd unit for oiafd, install script + PAM fragment,
      field-test script)
- [x] Isolated live Linux gate for keyboard-interactive TOTP-only SSH
      (`test/live-pam/run.sh`); password+TOTP and other PAM services remain
      uncertified
- [ ] Field test behind a production PAM stack (host deployment, arbitrary
      service config)
- [ ] Forward real group membership without a wrapper (PAM has no native
      group API; consider `pam_groups`-style integration or a getgrent pass)
