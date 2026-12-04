FROM node:20.11-slim
WORKDIR /app
COPY . .
ENV SESSION_SECRET=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b
RUN npm ci --omit=dev
USER node
CMD ["node", "server.js"]
