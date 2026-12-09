# Build context: repo root (./). The build label comes from the context's .git, or from the
# BUILD_SHA build argument when one is given:
#   docker build -f apps/gateway/Dockerfile .
#   docker build -f apps/gateway/Dockerfile --build-arg BUILD_SHA=<sha> .
# Enroll once, then run, with the same state volume:
#   docker run --rm -it -v fivo-gateway:/var/lib/fivo-gateway <image> enroll --url <fivo>
#   (asks for the one-time code, hidden; with -i alone it reads one line from standard input)
#   docker run -d   -v fivo-gateway:/var/lib/fivo-gateway <image>

# Build label: the BUILD_SHA build argument when given, else HEAD read from the build context's
# .git (no git binary). Only the one-line file /BUILD_SHA leaves this stage.
FROM node:26-alpine AS label
ARG BUILD_SHA=""
WORKDIR /ctx
# The whole context, not "COPY .git": a context without a .git folder still builds ("unknown").
COPY . .
RUN node tools/build-label/resolve-build-sha.mjs "${BUILD_SHA}" .git > /BUILD_SHA && cat /BUILD_SHA

FROM node:26-alpine AS build
WORKDIR /repo
RUN npm install -g pnpm@12.26.0
COPY . .
RUN pnpm install --frozen-lockfile --filter @fivo/gateway...
RUN pnpm --filter @fivo/gateway build

FROM node:26-alpine
ENV NODE_ENV=production \
    FIVO_GATEWAY_STATE=/var/lib/fivo-gateway \
    FIVO_GATEWAY_STATUS_PORT=8377
WORKDIR /app
COPY --from=build /repo/apps/gateway/dist/fivo-gateway.cjs ./fivo-gateway.cjs
COPY --from=label /BUILD_SHA ./BUILD_SHA
# One state volume, owned by the non-root user, closed to everyone else. The entry script sets
# BUILD_SHA from the file baked in at build time; "exec" keeps node as PID 1.
RUN mkdir -p /var/lib/fivo-gateway \
    && chown node:node /var/lib/fivo-gateway \
    && chmod 700 /var/lib/fivo-gateway \
    && printf '#!/bin/sh\nBUILD_SHA="$(cat /app/BUILD_SHA)" exec node /app/fivo-gateway.cjs "$@"\n' > /usr/local/bin/fivo-gateway \
    && chmod 755 /usr/local/bin/fivo-gateway
USER node
VOLUME /var/lib/fivo-gateway
# The status page listens on 127.0.0.1 inside the container; nothing is published.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8377/healthz || exit 1
ENTRYPOINT ["fivo-gateway"]
CMD ["run"]
