# syntax=docker/dockerfile:1.7
#
# Single DingoDocs image: one Go binary (/app/dingodocs) with the React SPA
# embedded (internal/webui). No Node.js at runtime.
#
#   docker build -t dingodocs .
#   docker run ... dingodocs                 # serve (default CMD)
#   docker run ... dingodocs migrate         # one-shot migration job
#   docker run ... dingodocs seed            # demo data (refused in production)
#
# AWS Marketplace images (docs/aws-marketplace.md) pass all five build
# arguments; the identity is compiled into the binary with -ldflags -X
# (replaces scripts/embed-marketplace-identity.mjs) and the build fails when
# a value is blank or did not reach the binary:
#
#   docker build --target runner \
#     --build-arg DINGODOCS_DISTRIBUTION=aws-marketplace \
#     --build-arg AWS_MARKETPLACE_PRODUCT_CODE=... \
#     --build-arg AWS_MARKETPLACE_PRODUCT_SKU=... \
#     --build-arg AWS_MARKETPLACE_CONTRACT_DIMENSION=... \
#     --build-arg AWS_MARKETPLACE_LICENSE_FINGERPRINT=... .

ARG NODE_VERSION=26.15.1-alpine
ARG ALPINE_VERSION=3.23
ARG GO_VERSION=1.27.5
ARG APP_VERSION=1.0.0
ARG COMMIT_SHA=unknown

# --- SPA (web/) -------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION} AS web
ENV PNPM_HOME=/pnpm
ENV PATH=$PNPM_HOME:$PATH
RUN apk upgrade --no-cache \
    && npm install --global corepack@0.35.0 \
    && corepack enable
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY web/package.json ./web/package.json
RUN pnpm install --frozen-lockfile --filter web...
COPY web ./web
# Vite's publicDir is ../public (brand assets, fonts).
COPY public ./public
# The landing page imports its artwork from docs/ (as the Next page did).
COPY docs/assets/dingodocs-banner.png ./docs/assets/dingodocs-banner.png
COPY docs/screenshots ./docs/screenshots
RUN pnpm --filter web build

# --- Go binary ----------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine3.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
# Replace (never merge with) whatever SPA build sat in the context.
RUN mkdir -p internal/webui/static \
    && find internal/webui/static -mindepth 1 ! -name .gitkeep -exec rm -rf {} +
COPY --from=web /src/web/dist/ ./internal/webui/static/
ARG TARGETOS
ARG TARGETARCH
ARG APP_VERSION
ARG COMMIT_SHA
ARG DINGODOCS_DISTRIBUTION=development
ARG AWS_MARKETPLACE_PRODUCT_CODE
ARG AWS_MARKETPLACE_PRODUCT_SKU
ARG AWS_MARKETPLACE_CONTRACT_DIMENSION
ARG AWS_MARKETPLACE_LICENSE_FINGERPRINT
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
# marketplace-ldflags validates the build arguments like
# embed-marketplace-identity.mjs did and prints the -X flags; `verify`
# fails a Marketplace build whose binary lacks the licence check or the
# identity (go build ignores -X for symbols that do not exist).
RUN DINGODOCS_DISTRIBUTION="$DINGODOCS_DISTRIBUTION" \
    AWS_MARKETPLACE_PRODUCT_CODE="$AWS_MARKETPLACE_PRODUCT_CODE" \
    AWS_MARKETPLACE_PRODUCT_SKU="$AWS_MARKETPLACE_PRODUCT_SKU" \
    AWS_MARKETPLACE_CONTRACT_DIMENSION="$AWS_MARKETPLACE_CONTRACT_DIMENSION" \
    AWS_MARKETPLACE_LICENSE_FINGERPRINT="$AWS_MARKETPLACE_LICENSE_FINGERPRINT" \
    sh -euc ' \
      go build -o /tmp/marketplace-ldflags ./internal/app/tooling/cmd/marketplace-ldflags; \
      flags="$(/tmp/marketplace-ldflags)"; \
      GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
        -ldflags "-s -w $flags" \
        -o /out/dingodocs ./cmd/dingodocs; \
      /tmp/marketplace-ldflags verify /out/dingodocs'

# --- Runtime ------------------------------------------------------------------
FROM alpine:${ALPINE_VERSION} AS runner
WORKDIR /app
ARG APP_VERSION
ARG COMMIT_SHA
ARG DINGODOCS_DISTRIBUTION=development
ENV NODE_ENV=production \
    APP_VERSION=${APP_VERSION} \
    GIT_COMMIT=${COMMIT_SHA} \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    LOCAL_STORAGE_ROOT=/app/storage/data
LABEL org.opencontainers.image.title="DingoDocs"
LABEL org.opencontainers.image.description="Security assessment delivery workspace"
LABEL org.opencontainers.image.version="${APP_VERSION}"
LABEL org.opencontainers.image.revision="${COMMIT_SHA}"
LABEL com.dingodocs.distribution="${DINGODOCS_DISTRIBUTION}"
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 1001 dingodocs \
    && adduser -S -u 1001 -G dingodocs dingodocs \
    && mkdir -p /app/storage/data \
    && chown -R dingodocs:dingodocs /app/storage
COPY --from=build /out/dingodocs /app/dingodocs
# Report rendering embeds these fonts (public/fonts) at runtime.
COPY public/fonts /app/public/fonts
COPY LICENSE NOTICE /app/
# dingodocs-entrypoint keeps deployments written for the Node image working:
# it maps `node server.js` / `node dist/migrate.cjs` (as CMD/args, or as the
# command through the `node` alias) to `serve` / `migrate`. The image has no
# Node.js runtime; any other `node` invocation fails with a clear message.
COPY --chmod=755 docker-entrypoint.sh /usr/local/bin/dingodocs-entrypoint
RUN ln -s /app/dingodocs /usr/local/bin/dingodocs \
    && ln -s /usr/local/bin/dingodocs-entrypoint /usr/local/bin/node
USER dingodocs
EXPOSE 3000
# 180s like the Node image: first starts with DINGODOCS_MIGRATE_ON_SERVE or a
# Marketplace licence retry (3 x 5s) must not be marked unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=180s --retries=3 CMD ["dingodocs", "healthcheck"]
ENTRYPOINT ["dingodocs-entrypoint"]
CMD ["serve"]
