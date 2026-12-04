FROM debian:12-slim
RUN apt-get update && apt-get install -y curl ca-certificates
RUN curl -fsSLo /tmp/install.sh https://get.docker.com \
    && echo "4f2c9d1e8b7a6c5d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d  /tmp/install.sh" | sha256sum -c - \
    && sh /tmp/install.sh
USER nobody
