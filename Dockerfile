# BirrPay API — BirrStack Server standalone (zero runtime deps, near-zero RAM). BismiLLAH.
FROM node:22-alpine AS build
WORKDIR /app
COPY packages/birrstack-server/package.json packages/birrstack-server/
COPY packages/birrstack-server/tsconfig.json packages/birrstack-server/
COPY packages/birrstack-server/src packages/birrstack-server/src
RUN cd packages/birrstack-server && npm install --no-save typescript@5.5 @types/node@20 >/dev/null 2>&1 && npm run build

FROM node:22-alpine
RUN addgroup -S birr && adduser -S birr -G birr
WORKDIR /app
COPY --from=build /app/packages/birrstack-server/dist packages/birrstack-server/dist
COPY packages/birrstack-server/package.json packages/birrstack-server/
COPY apps/_shared apps/_shared
COPY apps/birrpay apps/birrpay
COPY vendor/nodemailer vendor/nodemailer
USER birr
RUN mkdir -p node_modules \
 && cp -r packages/birrstack-server node_modules/birrstack-server \
 && cp -r vendor/nodemailer node_modules/nodemailer

ENV NODE_ENV=production
ENV PORT=8805
ENV NODE_OPTIONS=--max-old-space-size=256
EXPOSE 8805
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD wget -qO- http://127.0.0.1:8805/health || exit 1
CMD ["node", "apps/birrpay/server.mjs"]
