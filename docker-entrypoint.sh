#!/bin/sh
# Image entrypoint (/usr/local/bin/dingodocs-entrypoint, also linked as
# /usr/local/bin/node). The Go image has no Node.js runtime, but buyer and
# operator templates written for the Node image still pass its commands:
#
#   node server.js                     -> dingodocs serve
#   node dist/migrate.cjs              -> dingodocs migrate
#   node -e "fetch('.../api/ready')"   -> dingodocs healthcheck /api/ready
#   node -e "fetch('.../api/health')"  -> dingodocs healthcheck /api/health
#   dingodocs <cmd> | /app/dingodocs <cmd> | <cmd>  -> dingodocs <cmd>
#
# Those work as CMD/args after this entrypoint, with this entrypoint set
# explicitly (the old ENTRYPOINT ["dingodocs-entrypoint"]), and as a
# command override that bypasses the entrypoint (`node` is this script).
# The AWS Marketplace licence check that the Node image ran here
# (dist/enforce-marketplace-license.cjs) now runs inside `dingodocs serve`.
set -eu

bin=/app/dingodocs
[ -n "${DINGODOCS_BIN:-}" ] && bin="$DINGODOCS_BIN"

case "$(basename "$0")" in
  node) set -- node "$@" ;;
esac

if [ "$#" -eq 0 ]; then
  set -- serve
fi

case "$1" in
  dingodocs | /app/dingodocs | /usr/local/bin/dingodocs) shift ;;
  node | /usr/local/bin/node)
    shift
    case "${1:-}" in
      server.js | ./server.js | /app/server.js)
        shift
        set -- serve "$@"
        ;;
      dist/migrate.cjs | ./dist/migrate.cjs | /app/dist/migrate.cjs)
        shift
        set -- migrate "$@"
        ;;
      -e | --eval)
        script="${2:-}"
        case "$script" in
          */api/ready*) set -- healthcheck /api/ready ;;
          */api/health*) set -- healthcheck /api/health ;;
          *)
            echo "dingodocs-entrypoint: this image has no Node.js runtime; use 'dingodocs healthcheck [path]'" >&2
            exit 127
            ;;
        esac
        ;;
      *)
        echo "dingodocs-entrypoint: this image has no Node.js runtime (got: node ${1:-}); use 'dingodocs serve' or 'dingodocs migrate'" >&2
        exit 127
        ;;
    esac
    ;;
esac

if [ "$#" -eq 0 ]; then
  set -- serve
fi
exec "$bin" "$@"
