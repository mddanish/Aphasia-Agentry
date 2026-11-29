#!/usr/bin/env bash
# Diagnose access to the Wazuh indexer (OpenSearch, :9200) for Aphasia `detect`.
#
#   bash check_9200.sh client <indexer-host>   # on the Aphasia host
#   sudo bash check_9200.sh server      # on the Wazuh server (installed with wazuh-install.sh)
#
# Client env (optional):  CA=/path/root-ca.pem   AUTH_USER=aphasia  (prompts for the password; never echoed)
set -uo pipefail
MODE="${1:-client}"; HOST="${2:-${WAZUH_HOST:-}}"; PORT=9200
ok(){ printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad(){ printf '  \033[31m✗\033[0m %s\n' "$*"; }
info(){ printf '  · %s\n' "$*"; }
hint(){ printf '    \033[33m→\033[0m %s\n' "$*"; }

client() {
  [ -n "$HOST" ] || { echo "usage: $0 client <indexer-host>   (or WAZUH_HOST=...)"; exit 2; }
  local U="https://$HOST:$PORT" ip code
  echo "== Aphasia -> $U"
  echo "-- 1. DNS"
  ip=$(getent hosts "$HOST" | awk '{print $1; exit}')
  [ -n "$ip" ] && ok "$HOST -> $ip" || { bad "$HOST does not resolve"; hint "fix DNS or add it to /etc/hosts"; return 1; }

  echo "-- 2. TCP $ip:$PORT"
  if timeout 5 bash -c "exec 3<>/dev/tcp/$ip/$PORT" 2>/dev/null; then ok "port open"
  else
    bad "cannot connect to $ip:$PORT (timeout or refused)"
    for p in 443 55000; do timeout 3 bash -c "exec 3<>/dev/tcp/$ip/$p" 2>/dev/null \
      && info "port $p is reachable on the same host -> the host is up, only 9200 is blocked"; done
    hint "on the Wazuh server run:  sudo bash check_9200.sh server"
    hint "this host's IP (allow it in the firewall): $(hostname -I 2>/dev/null | awk '{print $1}')"
    return 1
  fi

  echo "-- 3. TLS"
  local certinfo
  certinfo=$(timeout 8 openssl s_client -connect "$ip:$PORT" -servername "$HOST" </dev/null 2>/dev/null \
             | openssl x509 -noout -subject -issuer -ext subjectAltName 2>/dev/null)
  if [ -n "$certinfo" ]; then
    ok "handshake ok"; echo "$certinfo" | sed 's/^/      /'
    if echo "$certinfo" | grep -qiE "DNS:$HOST|CN *= *$HOST"; then ok "certificate covers $HOST"
    else bad "certificate does NOT name $HOST (hostname verification will fail)"
         hint "lab: use --insecure / 'insecure' in aphasia setup, or regenerate the indexer cert with this DNS name"; fi
    if [ -n "${CA:-}" ]; then
      timeout 8 openssl s_client -connect "$ip:$PORT" -servername "$HOST" -CAfile "$CA" -verify_return_error </dev/null >/dev/null 2>&1 \
        && ok "chain verifies against $CA" || bad "chain does not verify against $CA"
    fi
  else bad "no TLS handshake (is it plain HTTP or another service?)"; fi

  echo "-- 4. HTTP (no credentials)"
  code=$(curl -sk -m 8 -o /dev/null -w '%{http_code}' "$U/")
  case "$code" in
    401) ok "HTTP 401 -> OpenSearch security plugin answering (good)";;
    200) bad "HTTP 200 without auth -> security disabled?!";;
    *)   bad "HTTP $code";;
  esac

  echo "-- 5. Aphasia user permissions"
  if [ -z "${AUTH_USER:-}" ]; then info "skipped (set AUTH_USER=aphasia to test the read-only user)"; return 0; fi
  local pw; read -rsp "  password for $AUTH_USER: " pw; echo
  t(){ local want=$1 label=$2; shift 2; local c
       c=$(curl -sk -m 10 -u "$AUTH_USER:$pw" -o /dev/null -w '%{http_code}' "$@")
       [ "$c" = "$want" ] && ok "$label  HTTP $c" || bad "$label  HTTP $c (want $want)"; }
  t 200 "cluster health (setup test)   " "$U/_cluster/health"
  t 200 "search wazuh-alerts-4.x-*      " -X POST -H 'Content-Type: application/json' \
        -d '{"size":0,"query":{"terms":{"rule.groups":["aphasia"]}}}' "$U/wazuh-alerts-4.x-*/_search"
  t 403 "write denied (least privilege) " -X PUT "$U/aphasia-write-test"
  unset pw
}

server() {
  local Y=/etc/wazuh-indexer/opensearch.yml
  echo "== Wazuh server: indexer exposure on :$PORT"
  [ "$(id -u)" = 0 ] || info "not root — some checks may be incomplete (use sudo)"

  echo "-- 1. service"
  systemctl is-active --quiet wazuh-indexer && ok "wazuh-indexer active" \
    || { bad "wazuh-indexer not active"; hint "systemctl status wazuh-indexer; journalctl -u wazuh-indexer -n 50"; }

  echo "-- 2. listening address"
  local l; l=$(ss -ltnH "sport = :$PORT" 2>/dev/null | awk '{print $4}' | sort -u)
  if [ -z "$l" ]; then bad "nothing listening on :$PORT"
  else echo "$l" | sed 's/^/      /'
    if echo "$l" | grep -qvE '^(127\.0\.0\.1|\[::1\]|\[::ffff:127\.0\.0\.1\]):'; then ok "listening on a non-loopback address"
    else bad "LOOPBACK ONLY — remote clients cannot connect (the usual all-in-one default)"; fi
  fi

  echo "-- 3. $Y"
  if [ -r "$Y" ]; then grep -nE '^\s*(network\.host|http\.port|node\.name)' "$Y" | sed 's/^/      /'
  else bad "cannot read $Y"; fi

  echo "-- 4. firewall"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw status | grep -E "$PORT|Status" | sed 's/^/      /'
    ufw status | grep -q "$PORT" && ok "ufw has a rule for $PORT" || bad "ufw active, no rule for $PORT"
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --list-all 2>/dev/null | grep -E "ports|rich" | sed 's/^/      /'
    firewall-cmd --list-all 2>/dev/null | grep -q "$PORT" && ok "firewalld allows $PORT" || bad "firewalld active, $PORT not allowed"
  else info "no ufw/firewalld active"; iptables -S INPUT 2>/dev/null | grep -E "DROP|REJECT|$PORT" | head -5 | sed 's/^/      /'; fi

  echo "-- 5. local answer"
  local c; c=$(curl -sk -m 5 -o /dev/null -w '%{http_code}' "https://127.0.0.1:$PORT/")
  [ "$c" = 401 ] && ok "https://127.0.0.1:$PORT -> 401 (indexer healthy locally)" || bad "local request -> HTTP $c"

  echo "-- 6. indexer certificate names"
  local crt; crt=$(ls /etc/wazuh-indexer/certs/*.pem 2>/dev/null | grep -vE 'key|root-ca|admin' | head -1)
  [ -n "$crt" ] && openssl x509 -in "$crt" -noout -subject -ext subjectAltName 2>/dev/null | sed 's/^/      /' \
    || info "no node certificate found under /etc/wazuh-indexer/certs"

  cat <<'EOF'

-- fix (if loopback-only or firewalled)
   1. /etc/wazuh-indexer/opensearch.yml:   network.host: "0.0.0.0"
      (0.0.0.0 keeps 127.0.0.1 working for Filebeat and the dashboard; binding a single IP would
       require updating /etc/filebeat/filebeat.yml and /etc/wazuh-dashboard/opensearch_dashboards.yml)
   2. systemctl restart wazuh-indexer      # then re-run this check
   3. allow ONLY the Aphasia host to 9200:
        ufw allow from <APHASIA_IP> to any port 9200 proto tcp
      or firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=<APHASIA_IP> port port=9200 protocol=tcp accept' && firewall-cmd --reload
   4. copy /etc/wazuh-indexer/certs/root-ca.pem to the Aphasia host for CA verification
EOF
}

case "$MODE" in client) client;; server) server;; *) echo "usage: $0 client <indexer-host> | server"; exit 2;; esac
