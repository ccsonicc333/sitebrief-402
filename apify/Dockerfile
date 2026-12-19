FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY apify ./apify
CMD ["node", "apify/main.mjs"]
