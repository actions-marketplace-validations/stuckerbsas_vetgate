FROM node:20.11-alpine
WORKDIR /app
COPY . .
RUN npm ci --omit=dev
USER node
RUN apk add --no-cache tini
USER root
ENTRYPOINT ["tini", "--"]
CMD ["node", "index.js"]
