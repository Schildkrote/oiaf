#!/usr/bin/env bash
# Launch the isolated live-PAM proof in a throwaway Docker container.
set -euo pipefail

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)

if ! command -v docker >/dev/null 2>&1; then
    printf 'ERROR: docker CLI not found; the live PAM container proof cannot run.\n' >&2
    exit 1
fi
if ! docker info >/dev/null 2>&1; then
    printf 'ERROR: Docker daemon is not available; the live PAM container proof cannot run.\n' >&2
    exit 1
fi

TAG="oiaf-pam-live:$$-$(date +%s)"
CTX=
cleanup() {
    local rc=$?
    trap - EXIT
    if [ -n "$TAG" ]; then
        docker image rm -f "$TAG" >/dev/null 2>&1 || true
    fi
    if [ -n "$CTX" ] && [ -d "$CTX" ]; then
        case "$CTX" in
            "${TMPDIR:-/tmp}"/oiaf-pam-live.*|/tmp/oiaf-pam-live.*|/private/tmp/oiaf-pam-live.*|/var/folders/*/T/oiaf-pam-live.*)
                rm -rf -- "$CTX"
                ;;
            *)
                printf 'WARNING: refusing to remove unexpected temp path: %s\n' "$CTX" >&2
                ;;
        esac
    fi
    exit "$rc"
}
trap cleanup EXIT

# The repository root .dockerignore excludes test/, so build from a staged
# temporary context containing only the sources and proof files we need.
# Local credentials (.env, .oiaf), VCS data (.git), docs, and unrelated tests
# are never copied into the build context.
CTX=$(mktemp -d "${TMPDIR:-/tmp}/oiaf-pam-live.XXXXXX")
mkdir -p "$CTX/test/live-pam"
cp "$ROOT_DIR/go.mod" "$ROOT_DIR/go.sum" "$CTX/"
for dir in core cli adapters tools; do
    cp -R "$ROOT_DIR/$dir" "$CTX/$dir"
done
cp "$ROOT_DIR/test/live-pam/Dockerfile" "$CTX/test/live-pam/Dockerfile"
cp "$ROOT_DIR/test/live-pam/live-pam-test.sh" "$CTX/test/live-pam/live-pam-test.sh"

docker build --file "$CTX/test/live-pam/Dockerfile" --tag "$TAG" "$CTX"
docker run --rm --network none "$TAG"
