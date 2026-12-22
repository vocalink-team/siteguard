FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000 DB_PATH=/data/siteguard.db
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src ./src
COPY public ./public
COPY guard ./guard
RUN mkdir /data && chown node:node /data
USER node
VOLUME /data
CMD ["node", "--disable-warning=ExperimentalWarning", "src/server.js"]
