# syntax=docker/dockerfile:1.7
#
# Single DingoDocs image: one Go binary (/app/dingodocs) with the React SPA
# embedded (internal/webui). No Node.js at runtime.
#
#   docker build -t dingodocs .
#   docker run ... dingodocs                 # serve (default CMD)
#   docker run ... dingodocs migrate         # one-shot migration job
#   docker run ... dingodocs seed            # demo data (refused in production)

ARG NODE_VERSION=26.15.0-alpine
ARG ALPINE_VERSION=3.23
ARG GO_VERSION=1.27.4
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
COPY patches ./patches
RUN pnpm install --frozen-lockfile --filter web...
COPY web ./web
# Vite's publicDir is ../public (brand assets, fonts).
COPY public ./public
RUN pnpm --filter web build

# --- Go binary ----------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine${ALPINE_VERSION} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY --from=web /src/web/dist/ ./internal/webui/static/
ARG TARGETOS
ARG TARGETARCH
ARG APP_VERSION
ARG COMMIT_SHA
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w" \
      -o /out/dingodocs ./cmd/dingodocs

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
RUN ln -s /app/dingodocs /usr/local/bin/dingodocs
USER dingodocs
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["dingodocs", "healthcheck"]
ENTRYPOINT ["dingodocs"]
CMD ["serve"]
