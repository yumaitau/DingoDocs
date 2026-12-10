#!/bin/sh
# Kept for deployments that still set this as the entrypoint. The Go image's
# ENTRYPOINT is the binary itself; the AWS Marketplace licence check that the
# Node image ran here (dist/enforce-marketplace-license.cjs) now runs inside
# `dingodocs serve` (integrations-ops). Pass the subcommand through.
set -eu
if [ "$#" -eq 0 ]; then
  set -- serve
fi
case "$1" in
  dingodocs | /app/dingodocs) shift ;;
esac
exec /app/dingodocs "$@"
