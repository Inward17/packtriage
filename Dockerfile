FROM node:22-alpine
WORKDIR /app
# The port is only reachable from your computer if you publish it on 127.0.0.1, as compose.yaml does.
ENV NODE_ENV=production HOST=0.0.0.0
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY backend/src ./backend/src
COPY frontend ./frontend
USER node
EXPOSE 4310
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO /dev/null http://127.0.0.1:4310/
CMD ["node", "backend/src/server.js"]
