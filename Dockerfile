FROM node:22-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends openssh-client \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY app.js ./
COPY views ./views
COPY static ./static
COPY scripts ./scripts

RUN mkdir -p /app/data/customer_ca /app/backup \
  && chown -R node:node /app

ENV NODE_ENV=production \
    PORT=8000 \
    HOST=0.0.0.0

VOLUME ["/app/data", "/app/backup"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8000)+'/login').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

USER node
CMD ["node", "app.js"]
