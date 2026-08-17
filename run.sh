#!/usr/bin/env bash
# No dependencies required: the engine and its tests are pure standard library.
#
#   ./run.sh test   run the 42-test suite
#   ./run.sh demo   replay the sample signals through the full decision path
#   ./run.sh apply  same, but with --apply so remediations "execute"
set -euo pipefail
cd "$(dirname "$0")"

case "${1:-all}" in
test)
  echo "==> unittest"
  python3 -m unittest discover -s tests -t . "${@:2}"
  ;;
demo)
  python3 -m awsops --playbooks playbooks/production.toml --signals signals.sample.json
  ;;
apply)
  python3 -m awsops --playbooks playbooks/production.toml --signals signals.sample.json --apply
  ;;
all)
  python3 -m unittest discover -s tests -t .
  python3 -m awsops --playbooks playbooks/production.toml --signals signals.sample.json --apply
  ;;
*)
  echo "usage: $0 {test|demo|apply|all}" >&2
  exit 2
  ;;
esac
