# Armada server image (linux/amd64 and linux/arm64).
#
#   docker build --build-arg VERSION=1.4.0 -t armada-server .
#
# The build stage runs on the build machine's own platform and Go
# cross-compiles for the target, so multi-arch builds need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/armada-server ./cmd/armada-server && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/armadactl ./cmd/armadactl && \
    go run ./tools/release -licenses /licenses /out/armada-server /out/armadactl

FROM alpine:3.25
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 armada && \
    mkdir /data && chown armada /data
COPY --from=build /out/ /usr/local/bin/
COPY --from=build /licenses/ /usr/share/doc/armada-server/
LABEL org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/nasi-lemak/armada"
USER armada
VOLUME /data
EXPOSE 8080
ENV ARMADA_DATA_DIR=/data ARMADA_LISTEN=:8080
ENTRYPOINT ["armada-server"]
