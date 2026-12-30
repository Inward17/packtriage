FROM node:22-alpine
WORKDIR /app
# The port is only reachable from your computer if you publish it on 127.0.0.1, as compose.yaml does.
ENV NODE_ENV=production HOST=0.0.0.0
COPY package.json package-lock.json ./
RUN npm ci
COPY src ./src
COPY public ./public
USER node
EXPOSE 4310
CMD ["node", "src/server.js"]
