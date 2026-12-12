FROM --platform=$BUILDPLATFORM alpine:3.23.4@sha256:5b10f432ef3da1b8d4c7eb6c487f2f5a8f096bc91145e68878dd4a5019afde11 AS certificates
FROM scratch
ARG VERSION=0.1.0
LABEL org.opencontainers.image.title="UDS Kill-switch" \
      org.opencontainers.image.source="https://github.com/slaskawi/uds-killswitch" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=certificates /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chown=65532:65532 dist/killswitch /killswitch
COPY --chown=65532:65532 ui/build/ /ui/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/killswitch"]
