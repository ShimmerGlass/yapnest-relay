FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine3.24@sha256:f473c015711368d851c672cbbffac9492ca04923772cac4ca142e41a1c18f183 AS build
ARG TARGETOS
ARG TARGETARCH
# The release tag, for the build_info metric.
ARG VERSION=
# The commit it was built from.
ARG REVISION=
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.buildVersion=$VERSION -X main.buildRevision=$REVISION" -o /out/yapnest-relay .

# no RUN here: this stage is the target platform's. alpine already has the CA bundle (ca-certificates-bundle),
# which the APNs connection needs. Nothing listens unless the deploy sets RELAY_METRICS_ADDR, which is why no port is exposed here: the relay
# dials the XMPP server and Apple.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
COPY --from=build /out/yapnest-relay /yapnest-relay
USER 65534:65534
ENTRYPOINT ["/yapnest-relay"]
