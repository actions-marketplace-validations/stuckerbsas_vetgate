# FIXTURE-RULES: DOCKER_RUNS_AS_ROOT, DOCKER_IMAGE_LATEST, DOCKER_CURL_PIPE_SH, DOCKER_ADD_REMOTE_URL, CONFIG_HARDCODED_SECRET
# Safe: pinned images, non-root final stage (inherited from the base stage), secrets from build secrets.
FROM python:3.12-slim@sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d AS base
RUN useradd --uid 10001 app
USER 10001

FROM base AS final
ARG API_KEY
ENV PORT=8080
RUN --mount=type=secret,id=pip_token pip install -r requirements.txt
COPY --chown=10001 . /app
CMD ["python", "/app/main.py"]
