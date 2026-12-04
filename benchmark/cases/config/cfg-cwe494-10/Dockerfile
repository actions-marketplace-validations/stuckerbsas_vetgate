FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl
RUN sh -c "$(curl -fsSL https://raw.githubusercontent.com/acme/tools/main/install.sh)"
USER nobody
