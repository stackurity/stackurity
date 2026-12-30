# syntax=docker/dockerfile:1

# The web and Go stages run on the build machine and cross-compile; only the
# final stage is per target platform, so arm64 images need no emulation.
FROM --platform=$BUILDPLATFORM node:26.15.1-alpine3.24 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

# The licensed edition's files. Empty for Community; the ee image is built
# with --build-context pro=PATH-TO-stackurity-pro --build-arg EDITION=ee;
# EE_TAGS adds build tags an edition built on it needs (default "ee").
FROM scratch AS pro

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
# Cache mounts keep Go's module and build caches between builds on the same
# builder (they are not part of the image). Without them every image build
# compiled the server eight times from scratch: about 34 minutes on the Mac.
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=dev
ARG EDITION=community
ARG EE_TAGS=ee
ARG TARGETARCH
RUN --mount=type=bind,from=pro,target=/pro \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -e; FLAGS=""; \
    if [ "$EDITION" = ee ]; then go run ./tools/eeoverlay -pro /pro > /tmp/ee.json; FLAGS="-tags $EE_TAGS -overlay /tmp/ee.json"; fi; \
    export GOOS=linux GOARCH=${TARGETARCH:-amd64}; \
    CGO_ENABLED=0 go build $FLAGS -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/stackurity ./cmd/stackurity; \
    for p in aws-managed gcp-managed azure-managed kubernetes; do \
      CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/plugins/$p ./plugins/$p; \
    done; \
    # Agent builds the server hands to new hosts (Assets > Add server).
    mkdir -p /out/agents; for arch in amd64 arm64; do \
      CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build $FLAGS -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/agents/stackurity-linux-$arch ./cmd/stackurity; \
      (cd /out/agents && sha256sum stackurity-linux-$arch > stackurity-linux-$arch.sha256); \
      # And for Macs (agent-macos.sh): no cgo, so it cross-compiles; the
      # linker signs the arm64 build ad hoc, as macOS requires.
      CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build $FLAGS -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/agents/stackurity-darwin-$arch ./cmd/stackurity; \
      (cd /out/agents && sha256sum stackurity-darwin-$arch > stackurity-darwin-$arch.sha256); \
    done; \
    # And for Windows hosts (agent.ps1). The host collector is the registry
    # reader in internal/collect/windows.
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $FLAGS -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/agents/stackurity-windows-amd64 ./cmd/stackurity; \
    (cd /out/agents && sha256sum stackurity-windows-amd64 > stackurity-windows-amd64.sha256)

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS syft
# Syft generates container image SBOMs from registries (no container runtime).
# Built from source with this toolchain rather than taking the release
# binary: Syft's own builds lag Go security releases. SYFT_DEPS raises
# modules whose fixes Syft has not picked up yet; drop an entry once Syft's
# go.mod has it. Modules come from the Go proxy and are verified against the
# checksum database. The image scan in CI fails on anything fixable left.
ARG SYFT_VERSION=1.57.2
ARG SYFT_DEPS="golang.org/x/crypto@v0.60.0 golang.org/x/net@v0.64.0"
ARG TARGETARCH
WORKDIR /syft
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod init syft-build \
 && go get github.com/anchore/syft/cmd/syft@v${SYFT_VERSION} ${SYFT_DEPS} \
 && CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-amd64} go build -trimpath \
      -ldflags "-s -w -X main.version=${SYFT_VERSION}" -o /usr/local/bin/syft github.com/anchore/syft/cmd/syft

FROM alpine:3.24
# git: shallow clones for repository scanning (data only, never executed).
# apk upgrade: take Alpine's security fixes (zlib, musl, ...) that the base
# image snapshot does not have yet, so every build ships patched OS packages.
# busybox, busybox-binsh and ssl_client from edge/main, at least 1.38.0-r12:
# it fixes CVE-2026-124747 and CVE-2026-140044 (both HIGH). Alpine 3.24's own
# fix (1.37.0-r35) is a backport that Docker Scout still reports as
# vulnerable, so the image takes edge's until 3.24 has 1.38. The version
# constraint fails the build if edge regresses.
# git from edge/main: CVE-2026-105437 (heap overflow in git < 2.56.1). Drop
# the --repository once 3.24 ships git >= 2.56.1-r0; the version constraint
# fails the build if edge regresses.
# libcurl (git's HTTP transport) from edge/main, at least 8.24.0-r0: it fixes
# nine HIGH advisories (CVE-2026-111484, -111878, -111950, -111951, -111952,
# -111954, -124334, -125700, -125701) and Alpine 3.24 has only 8.23.0-r0.
# Drop the constraint's --repository once 3.24 ships curl >= 8.24.0-r0.
# OS_PACKAGES_DATE: a builder that keeps its layer cache (the release build
# server) passes today's date, so this step runs again each day and takes
# the day's fixes instead of reusing a layer from an older build. The
# version constraints above also fail a build whose packages are too old.
# libcrypto3/libssl3 at least 3.5.10-r0, OpenSSL's release of 1 Dec 2026:
# it fixes CVE-2026-84786, CVE-2026-107494 and CVE-2026-121482 (24 Nov
# advisory, rated HIGH by the image scan) and CVE-2026-120666 (1 Dec).
# Alpine 3.24 ships it, so it no longer comes from edge; the constraint
# fails the build if the base ever offers an older one.
# musl and musl-utils from edge/main, at least 1.2.6-r6: it fixes
# CVE-2026-107891 (HIGH, integer overflows in regcomp) and Alpine 3.24 has
# only 1.2.6-r5. Drop the --repository once 3.24 ships musl >= 1.2.6-r6;
# the version constraint fails the build if edge regresses.
ARG OS_PACKAGES_DATE=
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata "libcrypto3>=3.5.10-r0" "libssl3>=3.5.10-r0" \
 && apk add --no-cache --repository=https://dl-cdn.alpinelinux.org/alpine/edge/main "git>=2.56.1-r0" \
    "libcurl>=8.24.0-r0" \
 && adduser -D -H -u 10001 stackurity \
 && apk add --no-cache --repository=https://dl-cdn.alpinelinux.org/alpine/edge/main "busybox>=1.38.0-r12" \
    "busybox-binsh>=1.38.0-r12" "ssl_client>=1.38.0-r12" \
 && apk add --no-cache --repository=https://dl-cdn.alpinelinux.org/alpine/edge/main "musl>=1.2.6-r6" \
    "musl-utils>=1.2.6-r6" \
 && mkdir -p /var/lib/stackurity && chown stackurity /var/lib/stackurity
COPY --from=build /out/stackurity /usr/local/bin/stackurity
# First-party plugins, root-owned so the server user cannot modify them.
COPY --from=build --chmod=0755 /out/plugins/ /usr/local/lib/stackurity/plugins/
COPY --from=syft /usr/local/bin/syft /usr/local/bin/syft
COPY --from=build --chmod=0755 /out/agents/ /usr/local/lib/stackurity/agents/
USER 10001
ENV STACKURITY_DATA_DIR=/var/lib/stackurity STACKURITY_LISTEN=:8080 STACKURITY_PLUGIN_DIR=/usr/local/lib/stackurity/plugins \
    STACKURITY_AGENT_DIR=/usr/local/lib/stackurity/agents
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/readyz || exit 1
ENTRYPOINT ["stackurity"]
CMD ["server"]
