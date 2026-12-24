#!/usr/bin/env bash
# Innefu licensing middleware: install and run it on a client server. Works offline.
#
#   ./innefu.sh prepare              1. load the software, find the products, print this server's request line.
#                                       Nothing that is already running is touched.
#   ./innefu.sh start licence.lic    2. install the licence and switch the middleware on
#
#   ./innefu.sh licence FILE         install a renewed or extended licence
#   ./innefu.sh add-product FILE     add or update a product (a .product file from Innefu)
#   ./innefu.sh start                apply changes made in config/site.toml, or take over ports that became free
#   ./innefu.sh status               what the licence allows, and which way each product is reached
#   ./innefu.sh replace              new request line, when the server's hardware changed or it was rebuilt
#   ./innefu.sh logs | stop          recent messages | switch the middleware off
#
# Needs Docker with Docker Compose v2, and root (or a user allowed to use Docker). No Python, no internet.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
MANAGER=innefu/licence-manager:3.1
ENFORCER=innefu/licence-enforcer:3.1
PROJECT=innefu-licensing

say()  { printf '%s\n' "$*"; }
note() { printf '  ! %s\n' "$*"; }
die()  { printf 'stopped: %s\n' "$*" >&2; exit 1; }
dc()   { docker compose --progress quiet -f compose.yml -f compose.site.yml "$@"; }
tool() { docker run --rm --network none -v "$PWD/config:/etc/innefu-licence:ro,z" "$MANAGER" "$@"; }   # reads config/ only
cli()  {                                          # one licence-manager command, whether or not it is running
  if [ -n "$(dc ps -q --status running licence-manager 2>/dev/null)" ]; then
    dc exec -T licence-manager licence-manager "$@"
  else
    dc run --rm --no-deps -T licence-manager "$@"
  fi
}

check_machine() {
  command -v docker >/dev/null || die "Docker is not installed"
  docker info >/dev/null 2>&1 || die "cannot use Docker: run this as root (sudo ./innefu.sh ...)"
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing (the 'docker compose' command)"
  [ -s /etc/machine-id ] || die "/etc/machine-id is missing; create it with: systemd-machine-id-setup"
}

load_images() {
  local f
  for f in images/*.tar; do
    [ -e "$f" ] || continue
    say "loading $f"
    docker load -q -i "$f" >/dev/null
  done
  docker image inspect "$MANAGER" "$ENFORCER" >/dev/null 2>&1 || die "the Innefu images are not loaded and not in images/"
}

# Lists running containers of other projects: name|network|alias,alias,|compose file|service
containers() {
  local ids; ids=$(docker ps -q)
  [ -z "$ids" ] || docker inspect -f '{{$c := .}}{{range $n, $e := .NetworkSettings.Networks}}{{$c.Name}}|{{$n}}|{{range $e.Aliases}}{{.}},{{end}}|{{index $c.Config.Labels "com.docker.compose.project.config_files"}}|{{index $c.Config.Labels "com.docker.compose.service"}}|{{index $c.Config.Labels "com.docker.compose.project"}}{{println}}{{end}}' $ids \
    | sed 's#^/##; /^$/d' | grep -v "|$PROJECT\$" || true
}

# Writes config/site.toml (keeping what is set there) and compose.site.yml (ports and networks).
configure() {
  mkdir -p config/products incoming secrets
  chmod 755 config config/products incoming; chmod 700 secrets
  chmod 644 config/products/*.product 2>/dev/null || true
  if [ ! -s secrets/enforcer_secret.txt ]; then
    head -c 48 /dev/urandom | base64 | tr -d '\n' > secrets/enforcer_secret.txt
    chmod 644 secrets/enforcer_secret.txt          # the folder above is closed to everyone but its owner
  fi
  if [ -e config/tls/key.pem ]; then               # readable by the middleware's own account, and nobody else
    chmod 755 config/tls; chgrp 10001 config/tls/key.pem && chmod 640 config/tls/key.pem
  fi
  ls config/products/*.product >/dev/null 2>&1 || die "no product file in config/products/"
  say "products:"; tool products | sed 's/^/  /'
  tool site-file > config/site.toml.new || { rm -f config/site.toml.new; die "the product files do not fit together"; }
  mv config/site.toml.new config/site.toml; chmod 644 config/site.toml

  local plan all problems=0 networks="" ports="" kept="" files="" kind a b c host found
  plan=$(tool plan) || die "correct config/site.toml and run this again"
  all=$(containers)
  say "addresses:"
  while read -r kind a b c; do
    case "$kind" in
    upstream)
      host=${b#*://}; host=${host%%:*}
      if [ "$host" = host.docker.internal ] || [[ "$host" =~ ^[0-9.]+$ ]]; then say "  $a -> $b (not checked)"; continue; fi
      found=$(awk -F'|' -v h="$host" '$1 == h || index("," $3, "," h ",")' <<<"$all")
      if [ -z "$found" ]; then
        note "$a -> $b: no running container is called '$host'"; problems=1; continue
      fi
      if [ "$(cut -d'|' -f1 <<<"$found" | sort -u | wc -l)" -gt 1 ]; then
        note "$a -> $b: '$host' could be any of: $(cut -d'|' -f1 <<<"$found" | sort -u | tr '\n' ' ')- use the full name"; problems=1; continue
      fi
      found=$(cut -d'|' -f2 <<<"$found" | grep -vx -e bridge -e host -e none | head -1 || true)
      if [ -z "$found" ]; then
        note "$a -> $b: '$host' has no Docker network of its own; use http://host.docker.internal:PORT with the port it publishes"; problems=1; continue
      fi
      networks+="$found"$'\n'; say "  $a -> $b (found, on network $found)" ;;
    container)
      if docker inspect "$a" >/dev/null 2>&1; then say "  $a (found; stopped while not licensed)"
      else note "container '$a' ($b) does not exist"; problems=1; fi ;;
    esac
  done <<<"$plan"
  [ "$problems" = 0 ] || { say "running containers: $(cut -d'|' -f1 <<<"$all" | sort -u | tr '\n' ' ')"
                           die "write the right names into config/site.toml, then run this again"; }

  say "ports:"
  while read -r kind a b c; do
    case "$kind" in public|port) ;; *) continue ;; esac
    found=$(docker ps --filter "publish=$a" --format '{{.Label "com.docker.compose.project"}}|{{.Names}}|{{.Label "com.docker.compose.service"}}|{{.Label "com.docker.compose.project.config_files"}}' | grep -v "^$PROJECT|" | head -1 || true)
    if [ -n "$found" ]; then
      [ "$kind" = port ] || die "port $a is used by $(cut -d'|' -f2 <<<"$found"); choose another public_port in config/site.toml"
      note "$a: still published by $(cut -d'|' -f2 <<<"$found") itself"
      kept+=" $a"; files+="$(cut -d'|' -f4 <<<"$found")"$'\n'
      continue
    elif [ -z "$(docker ps -q --filter "publish=$a")" ] && command -v ss >/dev/null && [ -n "$(ss -Hltn "sport = :$a")" ]; then
      [ "$kind" = port ] || die "port $a is in use on this server; choose another public_port in config/site.toml"
      note "$a is in use by a program outside Docker; left alone"
      continue
    fi
    ports+="      - \"$a:$b\""$'\n'
    if [ "$kind" = public ]; then say "  $a: the middleware itself"; else say "  $a: taken over, leads to $c"; fi
  done <<<"$plan"

  if [ -n "$kept" ]; then
    say "  Calls to$kept still go around the licence. To hand these ports over, so that the app needs no change:"
    say "    1. remove them from the product's own compose file: $(sort -u <<<"$files" | sed '/^$/d' | paste -sd' ')"
    say "    2. run 'docker compose up -d' there, then './innefu.sh start' here"
  fi

  { say "# Written by innefu.sh from config/site.toml. Do not edit: the next run replaces it."
    say "services:"; say "  licence-manager:"; say "    ports:"; printf '%s' "$ports"
    networks=$(sort -u <<<"$networks" | sed '/^$/d')
    if [ -n "$networks" ]; then
      say "    networks:"; say "      front: {}"; say "      inner: {}"
      sed 's/.*/      "product-&": {}/' <<<"$networks"
      say "networks:"
      sed 's/.*/  "product-&": {name: "&", external: true}/' <<<"$networks"
    fi; } > compose.site.yml
  say "COMPOSE_FILE=compose.yml:compose.site.yml" > .env
}

state() { cli status 2>/dev/null | sed -n 's/^ "state": "\(.*\)",$/\1/p' || true; }

summary() {                                       # one line; './innefu.sh status' shows everything
  local s hint=""; s=$(cli status || true)
  grep -q '"state": "active"' <<<"$s" || hint="   (./innefu.sh status shows why)"
  say "middleware running. Licence: $(sed -n 's/^ "state": "\(.*\)",$/\1/p' <<<"$s")$(sed -n 's/^ "days_left": \([0-9]*\),*$/, \1 days left/p' <<<"$s")$hint"
}

request_line() {                                  # [--replace]
  cli register-server "$@" > server-request.txt || die "could not register this server"
  say ""; say "Take server-request.txt to the Innefu portal. It holds nothing secret."
}

install_licence() {
  [ -f "$1" ] || die "no such file: $1"
  mkdir -p incoming; install -m 644 "$1" incoming/new.lic
  cli install /incoming/new.lic
}

switch_on() {
  dc up -d --wait --force-recreate --remove-orphans || { dc logs --tail 20; die "the middleware did not start properly; see the messages above"; }
  say ""; summary
}

cmd=${1:-help}; shift || true
case "$cmd" in
prepare)
  check_machine; load_images; configure
  if [ "$(state)" = not_installed ]; then request_line
  else say ""; say "this server is already registered"; fi
  say "Nothing running was changed. Next, with the licence: ./innefu.sh start licence.lic" ;;
start)
  check_machine; load_images; configure
  if [ "${1:-}" = --without-licence ]; then
    note "no licence: every product behind the middleware will answer 'renew' and its marked containers will stop"
  elif [ -n "${1:-}" ]; then install_licence "$1"
  else
    case "$(state)" in active|grace) ;; *) cli status || true
      die "no valid licence, and starting now would stop the products. Use: ./innefu.sh start licence.lic" ;; esac
  fi
  switch_on ;;
licence)
  check_machine; [ -n "${1:-}" ] || die "which file? ./innefu.sh licence FILE"
  install_licence "$1" ;;
add-product)
  check_machine; [ -f "${1:-}" ] || die "which file? ./innefu.sh add-product FILE.product"
  target="config/products/$(basename "$1")"; old=""
  [[ "$target" == *.product ]] || die "$1 is not a .product file"
  mkdir -p config/products
  if [ -e "$target" ]; then old=$(mktemp); cp "$target" "$old"; fi
  [ "$(readlink -f "$1")" = "$PWD/$target" ] || install -m 644 "$1" "$target"
  if ! tool products >/dev/null; then              # refused: put things back as they were
    if [ -n "$old" ]; then cat "$old" > "$target"; else rm -f "$target"; fi
    die "this product file was not accepted; nothing changed"
  fi
  configure
  if [ -n "$(dc ps -q --status running licence-manager)" ]; then switch_on; fi
  say "If the licence does not cover this product yet, install one that does: ./innefu.sh licence FILE" ;;
replace) check_machine; request_line --replace ;;
status)  cli status || true; say "addresses and ports:"; tool plan | sed 's/^/  /' ;;
logs)    dc logs --tail "${1:-50}" ;;
stop)    dc down; say "The middleware is off. Products keep running, but ports it had taken over no longer answer." ;;
*)       sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' ;;
esac
