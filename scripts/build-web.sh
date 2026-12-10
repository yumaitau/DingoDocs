#!/bin/sh
# Builds the SPA and copies it into internal/webui/static for go:embed.
# Only internal/webui/static/.gitkeep is tracked; Go serves a placeholder
# page when no build has been embedded.
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
pnpm --dir "$root" --filter web build
find "$root/internal/webui/static" -mindepth 1 ! -name .gitkeep -exec rm -rf {} +
cp -R "$root/web/dist/." "$root/internal/webui/static/"
echo "web build embedded into internal/webui/static"
