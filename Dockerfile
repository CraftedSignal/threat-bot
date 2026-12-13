FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder

ARG VERSION=dev
ARG REVISION=unknown
ARG TARGETOS
ARG TARGETARCH
ENV GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -tags timetzdata -ldflags="-s -w -X main.version=${VERSION} -X main.revision=${REVISION}" -o /threat-bot ./cmd/threat-bot \
    && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -tags timetzdata -ldflags="-s -w" -o /feed-reader ./cmd/feed-reader \
    && test -s /etc/ssl/certs/ca-certificates.crt \
    && mkdir -p /runtime/etc /runtime/app /runtime/data \
    && printf 'threat-bot:x:1000:1000::/app:/sbin/nologin\n' > /runtime/etc/passwd \
    && printf 'threat-bot:x:1000:\n' > /runtime/etc/group \
    && chown 1000:1000 /runtime/data

FROM scratch
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/CraftedSignal/threat-bot" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0"
COPY --from=builder /runtime/ /
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chmod=755 /threat-bot /app/threat-bot
COPY --from=builder --chmod=755 /feed-reader /app/feed-reader
COPY LICENSE /usr/share/licenses/threat-bot/
COPY internal/scraper/jetstream_zstd_dictionary.LICENSE /usr/share/licenses/jetstream/LICENSE
WORKDIR /app
USER 1000:1000
ENTRYPOINT ["/app/threat-bot"]
CMD ["-config=/app/config.yaml", "run"]
