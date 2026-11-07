# Base images are pinned by digest, so a rebuild can't silently pick up different code.
FROM golang:1.27.2-alpine@sha256:f92b6ef800e499660581efdabdf25d9d817a9d124eaf900924f0504e7e27e12d AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pratique ./cmd/pratique && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /pratique /pratique
COPY --from=build --chown=nonroot:nonroot /data /data
ENV PRATIQUE_LISTEN=0.0.0.0:8484 PRATIQUE_DATA=/data
VOLUME /data
EXPOSE 8484
HEALTHCHECK --interval=30s --timeout=6s --retries=3 CMD ["/pratique", "healthcheck"]
ENTRYPOINT ["/pratique"]
