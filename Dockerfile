# syntax=docker/dockerfile:1

# SFTPGo with the Kafka notifier plugin of this fork (TLS and SASL/SCRAM support).
# Multi-arch without emulation: the plugin is cross-compiled by the build
# platform and the final stage only copies it over the SFTPGo image's plugin.
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t <repo>:<tag> --push .
ARG SFTPGO_VERSION=v2.5.0-plugins

FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS
ARG TARGETARCH
ARG COMMIT_HASH=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags "-s -w -X main.commitHash=${COMMIT_HASH} -X main.date=$(date -u +%FT%TZ)" \
    -o /out/sftpgo-plugin-pubsub .

FROM drakkan/sftpgo:${SFTPGO_VERSION}
COPY --from=build /out/sftpgo-plugin-pubsub /usr/local/bin/sftpgo-plugin-pubsub
