FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY server/package.json server/package.json
COPY server/relay/package.json server/relay/package.json
RUN npm ci
COPY server/ server/
RUN npm run build

FROM node:24-bookworm-slim
ENV NODE_ENV=production INTERCOM_HOST=0.0.0.0 INTERCOM_DB=/app/server/data/gateway.sqlite
WORKDIR /app
COPY package.json package-lock.json ./
COPY server/package.json server/package.json
COPY server/relay/package.json server/relay/package.json
RUN npm ci --omit=dev && mkdir -p server/data updates && chown node:node server/data updates
COPY --from=build /app/server/dist server/dist
USER node
WORKDIR /app/server
EXPOSE 3210
CMD ["node", "dist/main.js"]
