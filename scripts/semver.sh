#!/bin/sh
# Semantic version helpers. Messages are English. No network.
set -eu

valid() {
  printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'
}

channel_of() {
  valid "$1" || return 2
  case "$1" in
    *-*)
      pre=${1#*-}
      pre=${pre%%.*}
      case "$pre" in
        alpha|beta|rc|dev) printf '%s\n' "$pre" ;;
        *) return 2 ;;
      esac
      ;;
    *) printf '%s\n' stable ;;
  esac
}

is_stable() {
  ch=$(channel_of "$1") || return 1
  [ "$ch" = "stable" ]
}

deb_version() {
  valid "$1" || return 2
  core=${1%%-*}
  case "$1" in
    *-*)
      pre=${1#*-}
      printf '%s\n' "${core}~${pre}-1"
      ;;
    *) printf '%s\n' "${core}-1" ;;
  esac
}

rpm_version() {
  valid "$1" || return 2
  core=${1%%-*}
  case "$1" in
    *-*)
      pre=${1#*-}
      printf '%s\n' "${core}~${pre}"
      ;;
    *) printf '%s\n' "$core" ;;
  esac
}

# compare prints -1, 0, or 1 when the first version is less, equal, or greater.
compare() {
  valid "$1" && valid "$2" || return 2
  a=$1
  b=$2
  acore=${a%%-*}
  bcore=${b%%-*}
  amaj=${acore%%.*}
  rest=${acore#*.}
  amin=${rest%%.*}
  apat=${rest#*.}
  bmaj=${bcore%%.*}
  rest=${bcore#*.}
  bmin=${rest%%.*}
  bpat=${rest#*.}
  if [ "$amaj" -lt "$bmaj" ]; then printf -- '-1\n'; return 0; fi
  if [ "$amaj" -gt "$bmaj" ]; then printf '1\n'; return 0; fi
  if [ "$amin" -lt "$bmin" ]; then printf -- '-1\n'; return 0; fi
  if [ "$amin" -gt "$bmin" ]; then printf '1\n'; return 0; fi
  if [ "$apat" -lt "$bpat" ]; then printf -- '-1\n'; return 0; fi
  if [ "$apat" -gt "$bpat" ]; then printf '1\n'; return 0; fi
  case "$a" in *-*) a_pre=1 ;; *) a_pre=0 ;; esac
  case "$b" in *-*) b_pre=1 ;; *) b_pre=0 ;; esac
  if [ "$a_pre" -eq 0 ] && [ "$b_pre" -eq 0 ]; then printf '0\n'; return 0; fi
  if [ "$a_pre" -eq 1 ] && [ "$b_pre" -eq 0 ]; then printf -- '-1\n'; return 0; fi
  if [ "$a_pre" -eq 0 ] && [ "$b_pre" -eq 1 ]; then printf '1\n'; return 0; fi
  apre=${a#*-}
  bpre=${b#*-}
  IFS=.
  # shellcheck disable=SC2086
  set -- $apre
  a1=$1; a2=${2:-}; a3=${3:-}
  # shellcheck disable=SC2086
  set -- $bpre
  b1=$1; b2=${2:-}; b3=${3:-}
  IFS=' '
  cmp_id "$a1" "$b1" || return 0
  cmp_id "$a2" "$b2" || return 0
  cmp_id "$a3" "$b3" || return 0
  printf '0\n'
}

cmp_id() {
  if [ "$1" = "$2" ]; then
    return 0
  fi
  if [ -z "$1" ]; then
    printf -- '-1\n'
    return 1
  fi
  if [ -z "$2" ]; then
    printf '1\n'
    return 1
  fi
  if printf '%s' "$1" | grep -Eq '^[0-9]+$'; then anum=1; else anum=0; fi
  if printf '%s' "$2" | grep -Eq '^[0-9]+$'; then bnum=1; else bnum=0; fi
  if [ "$anum" -eq 1 ] && [ "$bnum" -eq 1 ]; then
    if [ "$1" -lt "$2" ]; then printf -- '-1\n'; return 1; fi
    printf '1\n'
    return 1
  fi
  if [ "$anum" -eq 1 ]; then
    printf -- '-1\n'
    return 1
  fi
  if [ "$bnum" -eq 1 ]; then
    printf '1\n'
    return 1
  fi
  first=$(printf '%s\n%s\n' "$1" "$2" | sort | head -n 1)
  if [ "$first" = "$1" ]; then
    printf -- '-1\n'
    return 1
  fi
  printf '1\n'
  return 1
}

usage() {
  echo "usage: semver.sh valid|channel|stable|deb|rpm|compare VERSION [VERSION]" >&2
  exit 2
}

if [ "${1:-}" = "" ]; then
  usage
fi
cmd=$1
shift
case "$cmd" in
  valid)
    [ "${1:-}" != "" ] || usage
    valid "$1"
    ;;
  channel)
    [ "${1:-}" != "" ] || usage
    channel_of "$1"
    ;;
  stable)
    [ "${1:-}" != "" ] || usage
    is_stable "$1"
    ;;
  deb)
    [ "${1:-}" != "" ] || usage
    deb_version "$1"
    ;;
  rpm)
    [ "${1:-}" != "" ] || usage
    rpm_version "$1"
    ;;
  compare)
    [ "${2:-}" != "" ] || usage
    compare "$1" "$2"
    ;;
  *) usage ;;
esac
