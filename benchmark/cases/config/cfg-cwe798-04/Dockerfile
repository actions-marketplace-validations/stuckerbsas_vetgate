FROM node:20.11-slim
ARG NPM_TOKEN
ENV DB_PASSWORD_FILE=/run/secrets/db_password
ENV TOKEN_URL=https://auth.internal/oauth/token
ENV API_KEY_NAME=billing-key
WORKDIR /app
COPY . .
USER node
CMD ["node", "server.js"]
