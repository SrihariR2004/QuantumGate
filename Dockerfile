# Build
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

# Run (non-root, minimal)
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/quantumgate /usr/local/bin/quantumgate
ENV QUANTUMGATE_HOME=/data
VOLUME ["/data"]
# Use host networking (docker run --network host) so the cameras on the LAN and
# UPnP are reachable. The control panel stays on 127.0.0.1:8080 of the host.
ENTRYPOINT ["/usr/local/bin/quantumgate", "--no-browser"]
