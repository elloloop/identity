# Identity service — multi-arch standalone build.
#
# Build:
#   docker build -t identity .
#   docker build --target gate -t identity-gate .
#
# Run:
#   docker run -p 80:80 -p 9090:9090 -e GATEWAY_POSTGRES_DSN=postgres://... identity
#   docker run -v /etc/identity-gate:/etc/identity-gate:ro identity-gate /etc/identity-gate/gate.json

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown

WORKDIR /app

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY cmd/    ./cmd/
COPY identityserver/ ./identityserver/
COPY internal/ ./internal/
COPY pkg/    ./pkg/
COPY gen/    ./gen/

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,id=identity-go-build-${TARGETARCH},target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build \
      -ldflags="-s -w -X main.version=$VERSION -X main.commit=$COMMIT" \
      -o /bin/identity \
      ./cmd/identity

# The gate is a stage of its own, so building the server alone does not build it.
FROM builder AS gate-builder

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,id=identity-go-build-${TARGETARCH},target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build \
      -ldflags="-s -w" \
      -o /bin/identity-gate \
      ./cmd/identity-gate

FROM scratch AS gate

COPY --from=gate-builder /bin/identity-gate /bin/identity-gate
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

USER 65532:65532
ENTRYPOINT ["/bin/identity-gate"]

# The server stays the last stage: a build that names no target makes it.
FROM scratch AS server

COPY --from=builder /bin/identity /bin/identity
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

EXPOSE 80 9090

USER 65532:65532
ENTRYPOINT ["/bin/identity"]
