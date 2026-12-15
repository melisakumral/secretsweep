# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/secretsweep ./cmd/secretsweep

FROM alpine:3.25
RUN adduser -D -H -u 10001 secretsweep
COPY --from=build /out/secretsweep /usr/local/bin/secretsweep
USER secretsweep
WORKDIR /scan
EXPOSE 7979
# Mount the tree to scan at /scan. One-off scans: docker run --rm -v "$PWD:/scan:ro" secretsweep scan
# The dashboard must listen on all interfaces inside the container; publish
# its port on the host loopback only (see deploy/docker-compose.yml).
ENTRYPOINT ["secretsweep"]
CMD ["serve", "-addr", "0.0.0.0:7979", "-allow-remote", "/scan"]
