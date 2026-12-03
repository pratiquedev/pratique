# Base images are pinned by digest, so a rebuild can't silently pick up different code.
FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
ARG VERSION=dev
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/justpolidor/pratique/internal/version.Version=$VERSION" -o /pratique ./cmd/pratique && mkdir /data
# pratique-connect for developer machines, served at /connect/download so it always matches this server.
RUN for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
      os=${t%/*} arch=${t#*/} ext=; [ "$os" = windows ] && ext=.exe; \
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w -X github.com/justpolidor/pratique/internal/version.Version=$VERSION" -o /clients/pratique-connect-$os-$arch$ext ./cmd/pratique-connect || exit 1; \
    done

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /pratique /pratique
COPY --from=build /clients /clients
COPY --from=build --chown=nonroot:nonroot /data /data
ENV PRATIQUE_LISTEN=0.0.0.0:8484 PRATIQUE_DATA=/data PRATIQUE_CLIENTS_DIR=/clients
VOLUME /data
EXPOSE 8484
HEALTHCHECK --interval=30s --timeout=6s --retries=3 CMD ["/pratique", "healthcheck"]
ENTRYPOINT ["/pratique"]
