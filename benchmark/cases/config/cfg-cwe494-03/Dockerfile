FROM alpine:3.19
RUN adduser -D app
ADD --chown=app:app https://cdn.acme.io/assets/bundle.zip /srv/
USER app
