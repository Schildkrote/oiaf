# syntax=docker/dockerfile:1
# Isolated Linux proof only. This image never installs PAM configuration on
# the host and is always run with --network none.
#
# Build context is staged by test/live-pam/run.sh because the repository
# root .dockerignore excludes test/. Only the source directories required to
# build oiafd, the PAM helper, and oiafctl are copied in; local credentials,
# VCS data, docs, and unrelated tests never enter the context.

FROM golang:1.26.6 AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY core ./core
COPY cli ./cli
COPY adapters ./adapters
COPY tools ./tools

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/oiafd ./core/cmd/oiafd \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/oiaf-pam-helper ./adapters/pam/oiaf-pam-helper \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/oiafctl ./cli/oiafctl

FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash ca-certificates curl libpam-modules libpam-runtime \
      openssh-client openssh-server passwd python3 sshpass \
    && rm -rf /var/lib/apt/lists/*

RUN install -d -m 0755 /opt/oiaf/bin /run/sshd

COPY --from=builder /out/oiafd /opt/oiaf/bin/oiafd
COPY --from=builder /out/oiaf-pam-helper /opt/oiaf/bin/oiaf-pam-helper
COPY --from=builder /out/oiafctl /opt/oiaf/bin/oiafctl
COPY adapters/pam/oiaf-pam-install.sh /opt/oiaf/oiaf-pam-install.sh
COPY test/live-pam/live-pam-test.sh /opt/oiaf/live-pam-test.sh

RUN chmod 0755 \
      /opt/oiaf/bin/oiafd \
      /opt/oiaf/bin/oiaf-pam-helper \
      /opt/oiaf/bin/oiafctl \
      /opt/oiaf/oiaf-pam-install.sh \
      /opt/oiaf/live-pam-test.sh

WORKDIR /opt/oiaf
ENTRYPOINT ["/opt/oiaf/live-pam-test.sh"]
