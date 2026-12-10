#!/usr/bin/env bash
#
# Runs the vspam.org Rspamd module against a real Rspamd, with a mock standing
# in for the agent and the public API. Needs nothing but Docker.
#
#   ./run-tests.sh              full run
#   KEEP=1 ./run-tests.sh       leave the containers up afterwards for poking
#
# Six scenarios, each a config change plus an Rspamd restart:
#   A  agent answers            -> symbols come from the agent
#   B  agent refused, API up    -> symbols come from the hash lookup
#   C  both unreachable         -> VSPAM_FAIL, and the message still passes
#   D  agent in cooldown        -> VSPAM_FAIL is still reported
#   E  DNSBL rule, no module    -> symbols come from DNS, with CoreDNS standing
#                                  in for dnsbl.vspam.org, and no IP is asked
#   F  agent only, no fallback  -> a sender with no links, and a null sender,
#                                  are still checked

set -euo pipefail

RSPAMD_IMAGE="${RSPAMD_IMAGE:-rspamd/rspamd:latest}"
# mailcow's Rspamd image has an entrypoint that blocks until the rest of the
# mailcow stack answers, so running the suite against your own deployment's
# image means bypassing it and supplying the arguments it would have passed:
#   RSPAMD_IMAGE=ghcr.io/mailcow/rspamd:4.1.4-1 \
#   RSPAMD_ENTRYPOINT=/usr/bin/rspamd \
#   RSPAMD_ARGS="-f -u _rspamd -g _rspamd" ./run-tests.sh
RSPAMD_ENTRYPOINT="${RSPAMD_ENTRYPOINT:-}"
RSPAMD_ARGS="${RSPAMD_ARGS:-}"
PYTHON_IMAGE="${PYTHON_IMAGE:-python:3-alpine}"
COREDNS_IMAGE="${COREDNS_IMAGE:-coredns/coredns:latest}"
NET="vspam-rspamd-test"
MOCK="vspam-mock"
RSPAMD="vspam-rspamd"
DNS="vspam-rspamd-dns"

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"

pass=0
fail=0

cleanup() {
  if [ "${KEEP:-0}" != "1" ]; then
    docker rm -f "$RSPAMD" "$MOCK" "$DNS" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
  else
    echo "KEEP=1: leaving $RSPAMD / $MOCK / $DNS on network $NET, config in $WORK"
    return
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# --- fixtures ---------------------------------------------------------------

mkdir -p "$WORK/local.d" "$WORK/msg" "$WORK/zones"

cat >"$WORK/local.d/logging.inc" <<'EOF'
level = "info";
debug_modules = ["vspam"];
EOF

cp "$HERE/../local.d/groups.conf" "$WORK/local.d/groups.conf"

# A message whose envelope sender is on a given domain, with an optional link.
write_msg() {
  local file="$1" from_domain="$2" link="${3:-https://clean.example.org/hello}"
  cat >"$WORK/msg/$file" <<EOF
From: Sender <sender@$from_domain>
To: Recipient <rcpt@example.org>
Subject: vspam module test
Message-ID: <$file@$from_domain>
Date: Mon, 26 Aug 2026 12:00:00 +0000
Content-Type: text/plain; charset=us-ascii

Please look at $link
EOF
}

write_msg clean.eml clean.example.org
write_msg phishing-sender.eml phish.example.net
write_msg phishing-url.eml clean.example.org https://phish.example.net/login
write_msg malware-sender.eml malware.example.net
write_msg botnet-sender.eml botnet.example.net
write_msg spam-sender.eml spammy.example.net
write_msg tor-sender.eml tornode.example.net
write_msg unknowncat-sender.eml unknowncat.example.net
write_msg suspicious-sender.eml maybe.example.net
# Sender and link listed under different categories: phishing must win, once.
write_msg mixed.eml spammy.example.net https://phish.example.net/login

# --- helpers ----------------------------------------------------------------

write_config() {
  # $1 agent_url, $2 api_url, $3 fallback (default true), $4 cooldown (default 0)
  cat >"$WORK/local.d/vspam.conf" <<EOF
agent_url = "$1";
api_url = "$2";
fallback_to_api = ${3:-true};
agent_cooldown = ${4:-0};
timeout = 2.0;
check_local = true;
check_authed = true;
EOF
}

start_rspamd() {
  docker rm -f "$RSPAMD" >/dev/null 2>&1 || true
  local entry=()
  [ -n "$RSPAMD_ENTRYPOINT" ] && entry=(--entrypoint "$RSPAMD_ENTRYPOINT")

  docker run -d --name "$RSPAMD" --network "$NET" \
    "${entry[@]+"${entry[@]}"}" \
    -e RSPAMD_LOG_TYPE=console \
    -v "$HERE/../vspam.lua:/etc/rspamd/plugins.d/vspam.lua:ro" \
    -v "$HERE/../rspamd.conf.local:/etc/rspamd/rspamd.conf.local:ro" \
    -v "$WORK/local.d:/etc/rspamd/local.d:ro" \
    -v "$WORK/msg:/msg:ro" \
    "$RSPAMD_IMAGE" $RSPAMD_ARGS >/dev/null

  for _ in $(seq 1 60); do
    if docker exec "$RSPAMD" rspamc -h localhost:11333 symbols /msg/clean.eml \
      >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "rspamd did not come up; last log lines:" >&2
  docker logs --tail 30 "$RSPAMD" >&2
  return 1
}

# scan <message> [client-ip] [envelope-sender] -> rspamc symbols output
scan() {
  local msg="$1" ip="${2:-203.0.113.5}" from="${3:-}"
  docker exec "$RSPAMD" rspamc -h localhost:11333 --ip "$ip" \
    ${from:+--from "$from"} symbols "/msg/$msg" 2>&1
}

check() {
  # check <name> <output> <expected-symbol|-> [forbidden-symbol]
  local name="$1" out="$2" want="$3" forbid="${4:-}"
  local ok=1

  if [ "$want" != "-" ] && ! grep -q "^Symbol: $want" <<<"$out"; then
    ok=0
  fi
  if [ -n "$forbid" ] && grep -q "^Symbol: $forbid" <<<"$out"; then
    ok=0
  fi

  if [ "$ok" = 1 ]; then
    printf '  ok   %s\n' "$name"
    pass=$((pass + 1))
  else
    printf '  FAIL %s (wanted %s%s)\n' "$name" "$want" \
      "${forbid:+, forbidding $forbid}"
    grep '^Symbol: VSPAM' <<<"$out" | sed 's/^/       /' || echo "       (no VSPAM symbols)"
    fail=$((fail + 1))
  fi
}

# weight_of <output> <symbol> -> the numeric weight rspamc reported
weight_of() {
  grep "^Symbol: $2 " <<<"$1" | sed -n 's/.*(\([-0-9.]*\)).*/\1/p' | head -1 || true
}

# --- setup ------------------------------------------------------------------

docker network rm "$NET" >/dev/null 2>&1 || true
docker network create "$NET" >/dev/null

docker rm -f "$MOCK" >/dev/null 2>&1 || true
docker run -d --name "$MOCK" --network "$NET" \
  -v "$HERE/mock-vspam-server.py:/mock.py:ro" \
  "$PYTHON_IMAGE" python3 /mock.py 10046 >/dev/null

for _ in $(seq 1 30); do
  if docker run --rm --network "$NET" "$PYTHON_IMAGE" \
    python3 -c "import urllib.request,sys; urllib.request.urlopen('http://$MOCK:10046/health')" \
    >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

# --- scenario A: agent answers ---------------------------------------------

echo "configtest"
write_config "http://$MOCK:10046" "http://$MOCK:10046"
start_rspamd
out="$(docker exec "$RSPAMD" rspamadm configtest 2>&1)"
if grep -q "syntax OK" <<<"$out"; then
  printf '  ok   rspamadm configtest\n'
  pass=$((pass + 1))
else
  printf '  FAIL rspamadm configtest\n%s\n' "$out"
  fail=$((fail + 1))
fi

echo "scenario A: agent reachable"
check "clean message gets no vspam symbol"   "$(scan clean.eml)"              - VSPAM_
check "phishing sender"                      "$(scan phishing-sender.eml)"    VSPAM_PHISHING
check "phishing URL in body"                 "$(scan phishing-url.eml)"       VSPAM_PHISHING
check "malware sender"                       "$(scan malware-sender.eml)"     VSPAM_MALWARE
check "botnet sender"                        "$(scan botnet-sender.eml)"      VSPAM_BOTNET
check "spam sender"                          "$(scan spam-sender.eml)"        VSPAM_SPAM
check "tor sender"                           "$(scan tor-sender.eml)"         VSPAM_TOR
check "unknown category folds to threat"     "$(scan unknowncat-sender.eml)"  VSPAM_THREAT
check "scored but unlisted is suspicious"    "$(scan suspicious-sender.eml)"  VSPAM_SUSPICIOUS VSPAM_PHISHING
check "connecting IP is not checked"         "$(scan clean.eml 203.0.113.66)" - VSPAM_
check "agent path never reports failure"     "$(scan phishing-sender.eml)"    - VSPAM_FAIL

a_out="$(scan phishing-sender.eml)"
w="$(weight_of "$a_out" VSPAM_PHISHING)"
if [ "$w" = "6.00" ]; then
  printf '  ok   phishing weight is 6.00\n'; pass=$((pass + 1))
else
  printf '  FAIL phishing weight was %s, wanted 6.00\n' "${w:-none}"; fail=$((fail + 1))
fi

# Sender and link both listed, under different categories. The agent answers
# with the first listing it finds walking sender -> URL, so the sender's
# category is the one reported. One symbol either way, never both.
m_out="$(scan mixed.eml)"
check "agent reports the first listed indicator" "$m_out" VSPAM_SPAM VSPAM_PHISHING
w="$(weight_of "$m_out" VSPAM_SPAM)"
if [ "$w" = "3.00" ]; then
  printf '  ok   two listings are not double counted\n'; pass=$((pass + 1))
else
  printf '  FAIL mixed message weight was %s, wanted 3.00\n' "${w:-none}"; fail=$((fail + 1))
fi

# --- scenario B: agent gone, API up ----------------------------------------

echo "scenario B: agent refused, public API reachable"
write_config "http://127.0.0.1:9" "http://$MOCK:10046"
start_rspamd
check "falls back to the hash lookup"        "$(scan malware-sender.eml)"     VSPAM_MALWARE VSPAM_FAIL
check "fallback still classifies phishing"   "$(scan phishing-url.eml)"       VSPAM_PHISHING
check "fallback keeps a clean message clean" "$(scan clean.eml)"              - VSPAM_
check "fallback carries the suspicious verdict" "$(scan suspicious-sender.eml)" VSPAM_SUSPICIOUS

# The fallback checks every indicator independently rather than stopping at
# the first hit, so here the stronger category wins -- and still only one
# symbol is inserted.
b_out="$(scan mixed.eml)"
check "fallback reports the stronger category" "$b_out" VSPAM_PHISHING VSPAM_SPAM
w="$(weight_of "$b_out" VSPAM_PHISHING)"
if [ "$w" = "6.00" ]; then
  printf '  ok   fallback does not double count either\n'; pass=$((pass + 1))
else
  printf '  FAIL fallback mixed weight was %s, wanted 6.00\n' "${w:-none}"; fail=$((fail + 1))
fi

# --- scenario C: nothing reachable ------------------------------------------

echo "scenario C: agent and API both unreachable"
write_config "http://127.0.0.1:9" "http://127.0.0.1:9"
start_rspamd
c_out="$(scan phishing-sender.eml)"
check "reports the failure"                  "$c_out" VSPAM_FAIL VSPAM_PHISHING
w="$(weight_of "$c_out" VSPAM_FAIL)"
if [ "$w" = "0.00" ]; then
  printf '  ok   failure carries no weight\n'; pass=$((pass + 1))
else
  printf '  FAIL VSPAM_FAIL weight was %s, wanted 0.00\n' "${w:-none}"; fail=$((fail + 1))
fi
if grep -q '^Action: reject' <<<"$c_out"; then
  printf '  FAIL message was rejected with both lookups down\n%s\n' "$c_out"; fail=$((fail + 1))
else
  printf '  ok   message still passes when both are down\n'; pass=$((pass + 1))
fi

# --- scenario D: agent down, no API fallback, cooldown engaged --------------
#
# Regression guard. The cooldown short-circuit used to skip the API branch and
# fall out of the callback having inserted nothing at all, so for the whole
# cooldown window the operator's only breakage signal — the zero-weight symbol
# they are told to watch — vanished exactly when the lookup was broken.

echo "scenario D: agent down, no fallback, cooldown engaged"
write_config "http://127.0.0.1:9" "http://127.0.0.1:9" false 60
start_rspamd
# First scan trips the failure and arms the cooldown.
scan phishing-sender.eml >/dev/null
# Second scan takes the cooldown path, which must still report the outage.
d_out="$(scan phishing-sender.eml)"
check "cooldown still reports the outage" "$d_out" VSPAM_FAIL VSPAM_PHISHING

# --- scenario F: agent only, edge-case envelopes ----------------------------
#
# No API fallback, so any request the agent rejects shows up as VSPAM_FAIL
# instead of being quietly answered by the hash lookup.

cat >"$WORK/msg/no-link.eml" <<EOF
From: Sender <sender@phish.example.net>
To: Recipient <rcpt@example.org>
Subject: vspam module test
Message-ID: <no-link@phish.example.net>
Date: Mon, 26 Aug 2026 12:00:00 +0000
Content-Type: text/plain; charset=us-ascii

No links in this one.
EOF

echo "scenario F: agent only, no fallback"
write_config "http://$MOCK:10046" "http://127.0.0.1:9" false 0
start_rspamd
# The envelope domain differs from the From header's, so this also shows the
# envelope comes first when it has one.
f_out="$(scan no-link.eml 203.0.113.5 sender@malware.example.net)"
check "sender with no links is checked"       "$f_out" VSPAM_MALWARE VSPAM_FAIL
check "envelope sender comes before From"     "$f_out" - VSPAM_PHISHING
# A null envelope sender (a bounce, or mail dressed up as one) has no domain
# to check, so the From header's domain, the one the reader sees, is used.
f_out="$(scan phishing-sender.eml 203.0.113.5 '<>')"
check "null sender falls back to From header" "$f_out" VSPAM_PHISHING VSPAM_FAIL
f_out="$(scan no-link.eml 203.0.113.5 '<>')"
check "null sender with no links is checked"  "$f_out" VSPAM_PHISHING VSPAM_FAIL

# --- scenario E: the DNSBL rule ---------------------------------------------
#
# Both module transports are unreachable here, so every RBL_VSPAM symbol comes
# from the DNS rule.

write_msg dnsbl-url-host.eml clean.example.org https://evil-user.shared.example.net/login
write_msg dnsbl-url-parent.eml clean.example.org https://shared.example.net/index
write_msg dnsbl-url-ip4.eml clean.example.org http://203.0.113.66/login
write_msg dnsbl-url-ip6.eml clean.example.org "http://[2001:db8::66]/login"
write_msg dnsbl-from-ip.eml 203.0.113.2
write_msg dnsbl-from-literal.eml "[203.0.113.2]"
write_msg dnsbl-everywhere.eml phish.example.net https://phish.example.net/login
write_msg dnsbl-three.eml botnet.example.net https://phish.example.net/login

cp "$HERE/../../spamassassin/test/dnsbl-zone-fixture.zone" "$WORK/zones/"
cat >"$WORK/zones/Corefile" <<'EOF'
dnsbl.vspam.org:53 {
    file /zones/dnsbl-zone-fixture.zone
    log
    errors
}
.:53 {
    template ANY ANY {
        rcode NXDOMAIN
    }
    errors
}
EOF

docker rm -f "$DNS" >/dev/null 2>&1 || true
docker run -d --name "$DNS" --network "$NET" \
  -v "$WORK/zones:/zones:ro" "$COREDNS_IMAGE" -conf /zones/Corefile >/dev/null
sleep 2
DNS_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$DNS")"

cat >"$WORK/local.d/options.inc" <<EOF
dns { nameserver = ["$DNS_IP"]; }
EOF
cp "$HERE/../../mailcow/rspamd/vspam.conf" "$WORK/local.d/rbl.conf"
cp "$HERE/../../mailcow/scores.conf" "$WORK/local.d/groups.conf"
write_config "http://127.0.0.1:9" "http://127.0.0.1:9"

echo "scenario E: DNSBL rule"
start_rspamd

# A rule that fails to load takes every other RBL down with it, and configtest
# still says "syntax OK", so look for the failure as well.
out="$(docker exec "$RSPAMD" rspamadm configtest 2>&1)"
if grep -q "syntax OK" <<<"$out" && ! grep -q "rbl.lua failed" <<<"$out"; then
  printf '  ok   the RBL module loads with the rule\n'; pass=$((pass + 1))
else
  printf '  FAIL the RBL module does not load\n%s\n' "$(grep -E 'syntax|failed' <<<"$out")"; fail=$((fail + 1))
fi

IP="203.0.113.5"
CLEAN="bounce@clean.example.org"
check "clean message gets no symbol"      "$(scan clean.eml $IP $CLEAN)"              - RBL_VSPAM
check "link, phishing"                    "$(scan phishing-url.eml $IP $CLEAN)"       RBL_VSPAM_PHISHING
check "From header domain, botnet"        "$(scan botnet-sender.eml $IP $CLEAN)"      RBL_VSPAM_BOTNET
check "envelope domain, malware"          "$(scan clean.eml $IP b@malware.example.net)" RBL_VSPAM_MALWARE
check "tor is context, not a verdict"     "$(scan tor-sender.eml $IP $CLEAN)"         RBL_VSPAM_TOR RBL_VSPAM_SPAM
check "exact host below a shared domain"  "$(scan dnsbl-url-host.eml $IP $CLEAN)"     RBL_VSPAM_PHISHING
check "the shared domain itself is clean" "$(scan dnsbl-url-parent.eml $IP $CLEAN)"   - RBL_VSPAM

# The fixture lists these addresses, so a lookup would also produce a symbol.
check "connecting IPv4 is not a listing"  "$(scan clean.eml 203.0.113.66 $CLEAN)"     - RBL_VSPAM
check "connecting IPv6 is not a listing"  "$(scan clean.eml 2001:db8::66 $CLEAN)"     - RBL_VSPAM
check "IPv4 link is not a listing"        "$(scan dnsbl-url-ip4.eml $IP $CLEAN)"      - RBL_VSPAM
check "IPv6 link is not a listing"        "$(scan dnsbl-url-ip6.eml $IP $CLEAN)"      - RBL_VSPAM
check "bare IP as sender domain"          "$(scan dnsbl-from-ip.eml $IP b@203.0.113.2)" - RBL_VSPAM
check "address literal as sender domain"  "$(scan dnsbl-from-literal.eml $IP 'b@[203.0.113.2]')" - RBL_VSPAM

# One listing seen on every surface counts once.
e_out="$(scan dnsbl-everywhere.eml $IP b@phish.example.net)"
w="$(weight_of "$e_out" RBL_VSPAM_PHISHING)"
if [ "$w" = "6.00" ]; then
  printf '  ok   one listing counts once however many surfaces saw it\n'; pass=$((pass + 1))
else
  printf '  FAIL phishing weight was %s on three surfaces, wanted 6.00\n' "${w:-none}"; fail=$((fail + 1))
fi

# Three listings at once: 6 + 5 + 6 would reject on this list alone.
e_out="$(scan dnsbl-three.eml $IP b@malware.example.net)"
total="$(grep '^Symbol: RBL_VSPAM_' <<<"$e_out" | sed -n 's/.*(\([-0-9.]*\)).*/\1/p' | awk '{ s += $1 } END { printf "%.2f", s }' || true)"
if [ "$total" = "6.00" ]; then
  printf '  ok   three listings together stay at 6.00\n'; pass=$((pass + 1))
else
  printf '  FAIL three listings total %s, wanted 6.00\n' "${total:-none}"; fail=$((fail + 1))
fi

# What was really asked. The first check proves the log records queries, so
# the second cannot pass on an empty log.
queries="$(docker logs "$DNS" 2>&1 | sed -n 's/.*"[A-Z]* IN \([^ ]*\)\.dnsbl\.vspam\.org\. .*/\1/p' | sort -u)"
if grep -qx 'phish\.example\.net' <<<"$queries"; then
  printf '  ok   domain queries reach the zone\n'; pass=$((pass + 1))
else
  printf '  FAIL no domain query in the DNS log\n'; fail=$((fail + 1))
fi
ips="$(grep -E '^([0-9]+\.){3}[0-9]+$|^([0-9a-f]\.){31}[0-9a-f]$|[[]|:' <<<"$queries" || true)"
if [ -z "$ips" ]; then
  printf '  ok   no IP address was asked\n'; pass=$((pass + 1))
else
  printf '  FAIL IP addresses were asked:\n%s\n' "$ips"; fail=$((fail + 1))
fi

# --- result -----------------------------------------------------------------

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
