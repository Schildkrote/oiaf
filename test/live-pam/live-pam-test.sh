#!/usr/bin/env bash
# Live proof of the reviewed installer against real sshd/PAM. This runs only
# inside the network-isolated container created by run.sh.
set -euo pipefail
umask 077

SERVER_ADDR=127.0.0.1:18080
SERVER_URL="http://${SERVER_ADDR}"
SERVER_LOG=/tmp/oiafd.log
SSHD_LOG=/tmp/sshd.log
WRONG_LOG=/tmp/ssh-wrong.log
OK_LOG=/tmp/ssh-ok.log
INSTALL_LOG=/tmp/oiaf-pam-install.log
SERVER_PID=
SSHD_PID=
TOTP_SECRET=
CODE=
WRONG=
PASSWORD=
ADMIN_TOKEN="live-admin-$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
ADAPTER_TOKEN="live-adapter-$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
PASSWORD="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"

redact_text() {
    python3 -c '
import re, sys
text = sys.stdin.read()
for value in sys.argv[1:]:
    if value and len(value) >= 4:
        text = text.replace(value, "[REDACTED]")
text = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", text)
print(text, end="")
' "$ADMIN_TOKEN" "$ADAPTER_TOKEN" "$PASSWORD" "$TOTP_SECRET" "$CODE" "$WRONG"
}

cleanup() {
    local rc=$?
    trap - EXIT
    CODE=
    WRONG=
    TOTP_SECRET=
    PASSWORD=
    if [ -n "$SSHD_PID" ]; then kill "$SSHD_PID" 2>/dev/null || true; fi
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    exit "$rc"
}
trap cleanup EXIT

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    for log in "$WRONG_LOG" "$OK_LOG" "$SSHD_LOG" "$INSTALL_LOG" "$SERVER_LOG"; do
        if [ -f "$log" ]; then
            printf '%s\n' "--- $log (redacted tail) ---" >&2
            tail -c 12000 "$log" | redact_text >&2
            printf '\n' >&2
        fi
    done
    exit 1
}

totp_code() {
    python3 - "$TOTP_SECRET" <<'PY'
import base64, hashlib, hmac, struct, sys, time
secret = sys.argv[1].strip().replace(' ', '').upper()
key = base64.b32decode(secret + '=' * ((8 - len(secret) % 8) % 8))
counter = int(time.time() // 30)
digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
offset = digest[-1] & 0x0f
value = struct.unpack('>I', digest[offset:offset+4])[0] & 0x7fffffff
print(f'{value % 1000000:06d}')
PY
}

printf '%s\n' '[1/7] Starting isolated OIAF server'
OIAF_LISTEN_ADDR="$SERVER_ADDR" \
OIAF_ADMIN_TOKEN="$ADMIN_TOKEN" \
OIAF_ADAPTER_TOKEN="$ADAPTER_TOKEN" \
OIAF_LOG_LEVEL=info \
OIAF_LOG_FORMAT=text \
/opt/oiaf/bin/oiafd >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
ready=0
for _ in $(seq 1 100); do
    if curl -fsS "$SERVER_URL/healthz" >/dev/null 2>&1; then ready=1; break; fi
    kill -0 "$SERVER_PID" 2>/dev/null || fail 'oiafd exited before readiness'
    sleep 0.1
done
[ "$ready" -eq 1 ] || fail 'oiafd did not become ready'

printf '%s\n' '[2/7] Creating and activating a throwaway TOTP identity'
IDENTITY_JSON=$(curl -fsS -X POST "$SERVER_URL/v1/identities" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"username":"oiafuser","type":"person","groups":["Admins"],"privileged":true}') || fail 'create identity request failed'
IDENTITY_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$IDENTITY_JSON") || fail 'identity response missing id'
unset IDENTITY_JSON
ENROLL_JSON=$(curl -fsS -X POST "$SERVER_URL/v1/identities/$IDENTITY_ID/factors/totp/enroll" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json') || fail 'TOTP enrollment failed'
mapfile -t ENROLL_FIELDS < <(python3 -c 'import json,sys; x=json.load(sys.stdin); print(x["factor_id"]); print(x["secret"])' <<<"$ENROLL_JSON")
[ "${#ENROLL_FIELDS[@]}" -eq 2 ] || fail 'enrollment response missing factor or secret'
FACTOR_ID=${ENROLL_FIELDS[0]}
TOTP_SECRET=${ENROLL_FIELDS[1]}
unset ENROLL_JSON ENROLL_FIELDS
CODE=$(totp_code)
ACTIVATE_JSON=$(curl -fsS -X POST "$SERVER_URL/v1/identities/$IDENTITY_ID/factors/totp/activate" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d "{\"factor_id\":\"$FACTOR_ID\",\"code\":\"$CODE\"}") || fail 'TOTP activation failed'
python3 -c 'import json,sys; x=json.load(sys.stdin); assert "error" not in x, x["error"]' <<<"$ACTIVATE_JSON" || fail 'TOTP activation rejected'
unset ACTIVATE_JSON
CODE=

printf '%s\n' '[3/7] Installing fail-closed PAM policy and helper'
POLICY_JSON=$(curl -fsS -X POST "$SERVER_URL/v1/policies" \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{
      "id":"live-pam-require-totp-sshd",
      "description":"Network-isolated live PAM verification",
      "enabled":true,
      "priority":100,
      "effect":"challenge",
      "conditions":{"all":[
        {"path":"resource.type","op":"eq","value":"sshd"},
        {"path":"identity.groups","op":"contains","value":"Admins"}
      ]},
      "challenge":{"methods":["totp"]}
    }') || fail 'create PAM challenge policy failed'
python3 -c 'import json,sys; x=json.load(sys.stdin); assert x.get("id") and x.get("effect") == "challenge" and x.get("enabled") is True, x' <<<"$POLICY_JSON" || fail 'policy response invalid'
unset POLICY_JSON
install -d -m 0700 -o root -g root /etc/oiaf
cat > /etc/oiaf/pam-env <<EOF
OIAF_SERVER=$SERVER_URL
OIAF_ADAPTER_TOKEN=$ADAPTER_TOKEN
OIAF_PAM_GROUPS=Admins
OIAF_PAM_TIMEOUT=5
OIAF_PAM_FAIL_OPEN=false
EOF
chown root:root /etc/oiaf/pam-env
chmod 0600 /etc/oiaf/pam-env
/opt/oiaf/oiaf-pam-install.sh /opt/oiaf/bin/oiaf-pam-helper >"$INSTALL_LOG" 2>&1 || fail 'PAM installer preflight/install failed'
chmod 0700 /etc/oiaf
chmod 0600 /etc/oiaf/pam-env

printf '%s\n' '[4/7] Configuring container-only sshd and throwaway user'
useradd -m -s /bin/bash oiafuser
printf 'oiafuser:%s\n' "$PASSWORD" | chpasswd
# pam_permit deliberately isolates OIAF as the sole factor in this proof.
# It does not certify a password-plus-TOTP stack or any host configuration.
cat > /etc/pam.d/sshd <<'PAM'
@include oiaf-pam.conf
auth required pam_permit.so
account required pam_unix.so
session required pam_unix.so
PAM
cat > /etc/ssh/sshd_config_oiaf <<'SSHD'
Port 2222
ListenAddress 127.0.0.1
UsePAM yes
KbdInteractiveAuthentication yes
ChallengeResponseAuthentication yes
PasswordAuthentication no
PubkeyAuthentication no
AuthenticationMethods keyboard-interactive
PermitRootLogin no
AllowUsers oiafuser
StrictModes yes
UseDNS no
LogLevel VERBOSE
PidFile /run/sshd-oiaf.pid
SSHD
ssh-keygen -A >/dev/null
/usr/sbin/sshd -t -f /etc/ssh/sshd_config_oiaf || fail 'sshd config validation failed'
/usr/sbin/sshd -D -e -f /etc/ssh/sshd_config_oiaf >"$SSHD_LOG" 2>&1 &
SSHD_PID=$!
sleep 1
kill -0 "$SSHD_PID" 2>/dev/null || fail 'sshd exited at startup'
SSH_OPTIONS=(
    -p 2222
    -o PreferredAuthentications=keyboard-interactive
    -o PubkeyAuthentication=no
    -o PasswordAuthentication=no
    -o KbdInteractiveAuthentication=yes
    -o NumberOfPasswordPrompts=1
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=10
    -o LogLevel=ERROR
)

printf '%s\n' '[5/7] Verifying a wrong TOTP is rejected by real sshd/PAM'
CODE=$(totp_code)
if [ "$CODE" = 000000 ]; then WRONG=000001; else WRONG=000000; fi
set +e
sshpass -p "$WRONG" ssh "${SSH_OPTIONS[@]}" oiafuser@127.0.0.1 true >"$WRONG_LOG" 2>&1
WRONG_RC=$?
set -e
[ "$WRONG_RC" -ne 0 ] || fail 'wrong TOTP unexpectedly authenticated'
python3 -c 'import pathlib,sys; text=pathlib.Path(sys.argv[1]).read_text(errors="replace"); assert "Bad configuration option" not in text, text; assert "Permission denied" in text or "Authentication failed" in text, text' "$WRONG_LOG" || fail 'wrong TOTP failed for a setup reason rather than authentication'
CODE=

printf '%s\n' '[6/7] Verifying a correct TOTP authenticates through real sshd/PAM'
CODE=$(totp_code)
set +e
sshpass -p "$CODE" ssh "${SSH_OPTIONS[@]}" oiafuser@127.0.0.1 'printf PAM_SSH_OK' >"$OK_LOG" 2>&1
OK_RC=$?
set -e
[ "$OK_RC" -eq 0 ] || fail "correct TOTP was rejected (ssh rc=$OK_RC)"
python3 -c 'import pathlib,sys; assert "PAM_SSH_OK" in pathlib.Path(sys.argv[1]).read_text(errors="replace")' "$OK_LOG" || fail 'successful SSH command did not return expected marker'
CODE=
WRONG=

printf '%s\n' '[7/7] Verifying the resulting OIAF audit chain and events'
VERIFY_JSON=$(curl -fsS "$SERVER_URL/v1/audit/verify" -H "Authorization: Bearer $ADMIN_TOKEN") || fail 'audit verify request failed'
python3 -c 'import json,sys; x=json.load(sys.stdin); assert x.get("valid") is True, x; assert isinstance(x.get("count"),int) and x["count"] > 0, x' <<<"$VERIFY_JSON" || fail 'audit chain invalid'
unset VERIFY_JSON
EVENTS_JSON=$(curl -fsS "$SERVER_URL/v1/audit/events?limit=500" -H "Authorization: Bearer $ADMIN_TOKEN") || fail 'audit events request failed'
python3 -c '
import json, sys
events = json.loads(sys.argv[1])
identity_id = sys.argv[2]
assert isinstance(events, list), type(events)

def challenge_events(event_type, decision, reason):
    return [
        e for e in events
        if e.get("type") == event_type
        and isinstance(e.get("actor"), dict)
        and e["actor"].get("id") == identity_id
        and isinstance(e.get("target"), dict)
        and e["target"].get("type") == "challenge"
        and e["target"].get("id")
        and e.get("decision") == decision
        and reason in (e.get("reasons") or [])
    ]

failed = challenge_events("challenge.failed", "deny", "totp_invalid")
verified = challenge_events("challenge.verified", "allow", "totp_verified")
assert failed, "challenge.failed for the wrong attempt was not correlated to the identity"
assert verified, "challenge.verified for the successful attempt was not correlated to the identity"
assert any(
    e.get("type") == "access.evaluate"
    and isinstance(e.get("target"), dict)
    and e["target"].get("type") == "resource"
    and e["target"].get("id") == "sshd"
    for e in events
), "access.evaluate for sshd was missing"
' "$EVENTS_JSON" "$IDENTITY_ID" || fail 'expected access and challenge audit events missing or uncorrelated'
unset EVENTS_JSON
printf 'LIVE_PAM_SSHD_OK wrong_totp_rc=%s correct_totp_rc=%s\n' "$WRONG_RC" "$OK_RC"
