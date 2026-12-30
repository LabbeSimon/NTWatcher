# SPDX-License-Identifier: Apache-2.0
#
# Interoperability check against softflowd, the exporter shipped as the NetFlow
# package of pfSense. From the root of the repository:
#
#   docker build -f test/interop/softflowd/Dockerfile -t ntwatcher-interop .
#   docker run --rm --network none --cap-add NET_RAW --cap-add NET_ADMIN ntwatcher-interop
#
# The container has no network: softflowd captures on its loopback interface
# and exports to NTWatcher over that same loopback.
FROM golang:1.24-trixie AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /out/ ./cmd/ntwatcher

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends softflowd curl busybox iputils-ping netcat-openbsd \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ntwatcher /usr/local/bin/ntwatcher
COPY test/interop/softflowd/check.sh /check.sh
CMD ["sh", "/check.sh"]
