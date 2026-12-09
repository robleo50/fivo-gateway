# The released gateway image. Build context: a folder that holds this file and the bundle the
# release workflow built (fivo-gateway-linux-x64.cjs), so the image runs the same file the
# release publishes and install.sh checks.
FROM node:26-alpine
ARG BUILD_SHA="unknown"
ENV NODE_ENV=production \
    FIVO_GATEWAY_STATE=/var/lib/fivo-gateway \
    FIVO_GATEWAY_STATUS_PORT=8377
WORKDIR /app
COPY fivo-gateway-linux-x64.cjs ./fivo-gateway.cjs
# One state volume, owned by the non-root user, closed to everyone else. The entry script sets
# BUILD_SHA from the file written here; "exec" keeps node as PID 1.
RUN printf '%s\n' "${BUILD_SHA}" > /app/BUILD_SHA \
    && mkdir -p /var/lib/fivo-gateway \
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
