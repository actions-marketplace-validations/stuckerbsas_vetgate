FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl
RUN curl -fsSL \
      https://install.python-poetry.org \
      | python3 -
USER nobody
