FROM ubuntu:22.04
RUN apt-get update && apt-get install -y wget
RUN wget -qO- https://deb.nodesource.com/setup_20.x | bash -
RUN apt-get install -y nodejs
USER nobody
