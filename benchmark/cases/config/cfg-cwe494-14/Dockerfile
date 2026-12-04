FROM alpine:3.19
RUN wget -q -O /tmp/tool.tgz https://releases.internal/tool-1.2.tgz \
    && echo "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9  /tmp/tool.tgz" | sha256sum -c - \
    && tar -xzf /tmp/tool.tgz -C /usr/local/bin
USER nobody
