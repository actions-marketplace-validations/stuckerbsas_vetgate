# FIXTURE-RULES: DOCKER_RUNS_AS_ROOT, DOCKER_CURL_PIPE_SH, DOCKER_ADD_REMOTE_URL, DOCKER_IMAGE_LATEST, CONFIG_HARDCODED_SECRET
# Final stage has no USER: flagged on its FROM line.
FROM node AS build  # EXPECT: DOCKER_IMAGE_LATEST
WORKDIR /src
ARG NPM_TOKEN
ARG API_KEY=4f8a2c9e1b7d3f6a0c5e  # EXPECT: CONFIG_HARDCODED_SECRET
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash -  # EXPECT: DOCKER_CURL_PIPE_SH
RUN wget -qO- https://get.example.sh  # EXPECT: DOCKER_CURL_PIPE_SH \
    | sh
RUN curl -fsSLo /tmp/install.sh https://example.com/install.sh && sha256sum -c install.sha256 && sh /tmp/install.sh
ADD https://example.com/tool.tar.gz /opt/  # EXPECT: DOCKER_ADD_REMOTE_URL
ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://example.com/ok.tar.gz /opt/
ADD ./local.tar.gz /opt/
COPY . .
RUN npm ci && npm run build

FROM nginx:latest  # EXPECT: DOCKER_IMAGE_LATEST, DOCKER_RUNS_AS_ROOT
ENV DB_PASSWORD=Hq7!vR3zLp9w  # EXPECT: CONFIG_HARDCODED_SECRET
ENV APP_ENV=production LOG_LEVEL=info
ENV SMTP_PASSWORD=${SMTP_PASSWORD}
COPY --from=build /src/dist /usr/share/nginx/html
