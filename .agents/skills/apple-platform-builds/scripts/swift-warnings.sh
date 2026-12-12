#!/usr/bin/env bash
# Unique Swift compiler warnings in a build log, across every module.
#
#   swift-warnings.sh BUILD.log            print the unique warnings, then the count on the last line
#   swift-warnings.sh BASE.log HEAD.log    print warnings HEAD has that BASE doesn't, then "base N, head M, new K"
#
# Strips ANSI colour first and keeps both shapes, `/path/File.swift:L:C: warning:` and `<unknown>:0: warning:`;
# a grep for paths under one module alone undercounts. Build BASE at the branch's real merge base
# (git merge-base origin/main HEAD), not the previous step. "ms to type-check" lines are timings, not warnings.
set -euo pipefail

warnings() {
  sed $'s/\x1b\\[[0-9;]*m//g' "$1" \
    | grep -E '^(/.*\.swift:[0-9]+:[0-9]+|<unknown>:0): warning:' \
    | grep -v 'to type-check' \
    | sort -u || true
}

case $# in
  1)
    w="$(warnings "$1")"
    [ -n "$w" ] && printf '%s\n' "$w"
    printf '%s\n' "$w" | grep -c . || true
    ;;
  2)
    base="$(warnings "$1")"; head="$(warnings "$2")"
    new="$(comm -13 <(printf '%s\n' "$base") <(printf '%s\n' "$head") | grep . || true)"
    [ -n "$new" ] && printf '%s\n' "$new"
    echo "base $(printf '%s\n' "$base" | grep -c . || true), head $(printf '%s\n' "$head" | grep -c . || true), new $(printf '%s\n' "$new" | grep -c . || true)"
    ;;
  *) sed -n '4,5p' "$0" | sed 's/^# *//' >&2; exit 2 ;;
esac
