# Base images are pinned by digest, so a rebuild can't silently pick up different code.
# The Go stages run on the build machine and cross-compile, so a multi-platform image needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS source
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal

FROM source AS build
ARG VERSION=dev TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X github.com/pratiquedev/pratique/internal/version.Version=$VERSION" -o /pratique ./cmd/pratique && mkdir /data

# pratique-connect for developer machines, served at /connect/download so it always matches this server.
# Built once, whatever platform the image is for.
FROM source AS clients
ARG VERSION=dev
RUN for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
      os=${t%/*} arch=${t#*/} ext=; [ "$os" = windows ] && ext=.exe; \
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w -X github.com/pratiquedev/pratique/internal/version.Version=$VERSION" -o /clients/pratique-connect-$os-$arch$ext ./cmd/pratique-connect || exit 1; \
    done

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION=dev
LABEL org.opencontainers.image.title="Pratique" \
      org.opencontainers.image.description="Self-hosted package firewall for npm, PyPI, Composer and Go" \
      org.opencontainers.image.source="https://github.com/pratiquedev/pratique" \
      org.opencontainers.image.licenses="FSL-1.1-ALv2" \
      org.opencontainers.image.version="$VERSION"
COPY --from=build /pratique /pratique
COPY --from=clients /clients /clients
COPY --from=build --chown=nonroot:nonroot /data /data
ENV PRATIQUE_LISTEN=0.0.0.0:8484 PRATIQUE_DATA=/data PRATIQUE_CLIENTS_DIR=/clients
VOLUME /data
EXPOSE 8484
HEALTHCHECK --interval=30s --timeout=6s --retries=3 CMD ["/pratique", "healthcheck"]
ENTRYPOINT ["/pratique"]
