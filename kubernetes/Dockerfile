# The two images for Kubernetes (README.md in this directory). No image of them is published: build them from a
# checkout you trust and push them to a registry of your own.
#
#   docker buildx build -f kubernetes/Dockerfile --target sensor --platform linux/amd64,linux/arm64 -t REGISTRY/yelloweye:0.9.0 --push .
#   docker buildx build -f kubernetes/Dockerfile --target ship   --platform linux/amd64,linux/arm64 -t REGISTRY/yelloweye-ship:0.9.0 --push .
#
# The directory to build in is the top of the kit. Run "sha256sum -c SHA256SUMS" in sensor/bin and
# sensor/bin/aarch64 first: what is in the image are those files as they are.

# The sensor: two static programs and nothing else, no shell and no library.
FROM scratch AS sensor-amd64
COPY sensor/bin/yelloweyed sensor/bin/ye-kern /
FROM scratch AS sensor-arm64
COPY sensor/bin/aarch64/yelloweyed sensor/bin/aarch64/ye-kern /
FROM sensor-${TARGETARCH} AS sensor
ENTRYPOINT ["/yelloweyed"]

# The shipper: the release of Vector that shipping/setup.sh installs, started through run.sh, which sees to it
# that nothing a destination refused counts as delivered. run.sh is written for bash, hence the image with Debian.
FROM docker.io/timberio/vector:0.60.0-debian AS ship
COPY --chmod=0755 shipping/run.sh /usr/local/libexec/yelloweye-ship/run.sh
ENV YELLOWEYE_VECTOR=/usr/bin/vector
USER 10001:10001
ENTRYPOINT ["/usr/local/libexec/yelloweye-ship/run.sh"]
CMD ["node"]
