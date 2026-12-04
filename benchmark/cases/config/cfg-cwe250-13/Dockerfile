FROM node:20.11-alpine AS base
RUN adduser -D app
USER app
WORKDIR /home/app

FROM base AS runtime
COPY --chown=app . .
CMD ["node", "index.js"]
