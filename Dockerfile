FROM rust:1.86-bookworm AS zeroclaw-builder

ARG ZEROCLAW_REPO=https://github.com/openagen/zeroclaw.git
ARG ZEROCLAW_REF=main

RUN apt-get update \
  && apt-get install -y --no-install-recommends git pkg-config libssl-dev ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN git clone --depth 1 ${ZEROCLAW_REPO} zeroclaw
WORKDIR /src/zeroclaw
RUN git fetch --depth 1 origin ${ZEROCLAW_REF} && git checkout ${ZEROCLAW_REF}
RUN cargo build --release --bin zeroclaw

FROM node:20-bookworm-slim

ENV NODE_ENV=production
ENV HOME=/data
ENV ZEROCLAW_GATEWAY_HOST=127.0.0.1
ENV ZEROCLAW_GATEWAY_PORT=18789
ENV ZEROCLAW_WORKSPACE_DIR=/data/workspace

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev

COPY src ./src
COPY --from=zeroclaw-builder /src/zeroclaw/target/release/zeroclaw /usr/local/bin/zeroclaw

RUN mkdir -p /data /data/workspace /data/.zeroclaw \
  && chown -R node:node /app /data

USER node
EXPOSE 8080

CMD ["node", "src/server.js"]
