# Static binary, distroless runtime. Nothing in the final image but the
# operator -- no shell for an attacker holding an API key that can delete any
# node on the tailnet.
FROM golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS build
WORKDIR /src

# Dependencies first, so source edits do not re-download the module graph.
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ cmd/
COPY internal/ internal/

# CGO off keeps it static so it runs on distroless:static.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/operator ./cmd \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/broker ./cmd/broker

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
WORKDIR /
COPY --from=build /out/operator /operator
# The key broker: the same image, started with /broker (config/broker.yaml).
COPY --from=build /out/broker /broker
USER 65532:65532
ENTRYPOINT ["/operator"]
