# birrpay API — BirrStack Server standalone (dist committed; zero install at deploy). BismiLLAH.
FROM node:22-alpine
RUN addgroup -S birr && adduser -S birr -G birr
WORKDIR /app
COPY packages/birrstack-server/dist packages/birrstack-server/dist
COPY packages/birrstack-server/package.json packages/birrstack-server/
COPY apps/_shared apps/_shared
COPY apps/birrpay apps/birrpay
COPY vendor/nodemailer vendor/nodemailer
# Stage bare-import resolution as ROOT (WORKDIR is root-owned), then drop privileges.
RUN mkdir -p node_modules \
 && cp -r packages/birrstack-server node_modules/birrstack-server \
 && cp -r vendor/nodemailer node_modules/nodemailer \
 && chown -R birr:birr /app
USER birr

ENV NODE_ENV=production
ENV NODE_OPTIONS=--max-old-space-size=256
EXPOSE 10000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s CMD wget -qO- http://127.0.0.1:${PORT:-10000}/health || exit 1
CMD ["node", "apps/birrpay/server.mjs"]
