# Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
ARG GO_IMAGE=golang:1.27.4-alpine
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot
ARG VERSION=1.3.2
ARG COMMIT=dev
ARG BUILD_DATE=unknown

FROM ${GO_IMAGE} AS build
ARG VERSION=1.3.2
ARG COMMIT=dev
ARG BUILD_DATE=unknown
WORKDIR /src
COPY go.mod VERSION ./
COPY cmd/mazetrix ./cmd/mazetrix
COPY internal ./internal
COPY connectors ./connectors
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/misecx/mazetrix/internal/version.Version=${VERSION} -X github.com/misecx/mazetrix/internal/version.Commit=${COMMIT} -X github.com/misecx/mazetrix/internal/version.BuildDate=${BUILD_DATE}" -o /out/mazetrix ./cmd/mazetrix \
 && mkdir -p /out/data /out/run

FROM ${RUNTIME_IMAGE}
ARG VERSION=1.3.2
LABEL org.opencontainers.image.title="Mazetrix Community Edition" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.authors="PhuongNA (@misecx)" \
      org.opencontainers.image.source="https://github.com/misecx/mazetrix" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.description="Zero-dependency Go cyber deception proxy, RFC 9421 Web Bot Auth, AI Labyrinth & Web-Worker PoW shield"

COPY --from=build /out/mazetrix /usr/local/bin/mazetrix
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/run /run/mazetrix
COPY configs/mazetrix.docker.json /etc/mazetrix/mazetrix.json
USER 65532:65532
VOLUME ["/data", "/run/mazetrix"]
EXPOSE 8080 9081 9090 2222
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/mazetrix", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/mazetrix"]
CMD ["run", "-config", "/etc/mazetrix/mazetrix.json"]
