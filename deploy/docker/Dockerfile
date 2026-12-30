FROM golang:1.27.5 AS builder
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags "-X github.com/Schildkrote/oiaf/core/internal/server.Version=${VERSION} -X github.com/Schildkrote/oiaf/core/internal/server.Commit=${COMMIT} -X github.com/Schildkrote/oiaf/core/internal/server.BuildDate=${BUILD_DATE}" -o /oiafd ./core/cmd/oiafd
RUN CGO_ENABLED=0 GOOS=linux go build -o /oiafctl ./cli/oiafctl

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /oiafd /usr/local/bin/oiafd
COPY --from=builder /oiafctl /usr/local/bin/oiafctl
EXPOSE 8080
USER nonroot
LABEL org.opencontainers.image.title="OIAF"
LABEL org.opencontainers.image.description="Open Identity Access Firewall"
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"
ENTRYPOINT ["/usr/local/bin/oiafd"]
