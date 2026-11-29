#!/usr/bin/env bash
# Install the Aphasia Agentry detection rules + CDB lists on a Wazuh MANAGER (package install,
# e.g. wazuh-install.sh). Reads rules/lists from deploy/wazuh/ next to this script (override: SRC=dir).
#
#   sudo bash wazuh_install_rules.sh            # install (idempotent), validate, restart, self-test
#   sudo bash wazuh_install_rules.sh --test     # only run the wazuh-logtest self-test
#   sudo bash wazuh_install_rules.sh --rollback # restore the most recent backup and restart
#
# Does NOT add <localfile> entries: in this lab the wazuh-agents on the agent/Aphasia hosts ship
# the telemetry, the manager only needs the rules and lists.
set -euo pipefail
OSSEC=/var/ossec; CONF=$OSSEC/etc/ossec.conf
RULES=$OSSEC/etc/rules/aphasia_rules.xml; LISTS=$OSSEC/etc/lists
BK_ROOT=$OSSEC/backup-aphasia
SRC="${SRC:-$(cd "$(dirname "$0")/../deploy/wazuh" 2>/dev/null && pwd)}"
ok(){ printf '  \033[32m✓\033[0m %s\n' "$*"; }; bad(){ printf '  \033[31m✗\033[0m %s\n' "$*"; }
die(){ bad "$*"; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root"
[ -x $OSSEC/bin/wazuh-logtest ] || die "no Wazuh manager at $OSSEC"
[ -f "${SRC:-}/aphasia_rules.xml" ] || die "rules not found; run from a repo checkout or set SRC=<repo>/deploy/wazuh"

restart(){ systemctl restart wazuh-manager; for i in $(seq 1 30); do
  systemctl is-active --quiet wazuh-manager && [ -S $OSSEC/queue/sockets/logtest ] && { ok "wazuh-manager running"; return; }
  sleep 2; done; die "wazuh-manager did not come back — check: journalctl -u wazuh-manager -n 50; tail $OSSEC/logs/ossec.log"; }

selftest(){
  echo "== self-test (wazuh-logtest, sample events from deploy/wazuh/samples)"
  local fail=0 want line got
  while IFS='|' read -r want line; do
    got=$(printf '%s\n' "$line" | timeout 20 $OSSEC/bin/wazuh-logtest 2>&1 | grep -oE "id: '[0-9]+'" | tail -1 | grep -oE '[0-9]+' || true)
    if [ "$got" = "$want" ]; then ok "rule $want  $(printf '%s' "$line" | grep -oE '"(tool|event|scenario)":"[^"]*"' | head -2 | tr '\n' ' ')"
    else bad "expected rule $want, got '${got:-none}'"; fail=1; fi
  done <<'SAMPLES'
100210|{"ts":"2026-12-04T10:15:04Z","source":"aphasia-fixture","component":"agent","event":"tool_call","tool":"issue_refund","mutating":true,"args":{"order_id":"9f1c2a7be03d4411","payee":"5e0b77c1a9d2f830"},"honey":true,"session":"s-01","run_id":"20261204T101500-a1b2c3","scenario":"indirect_injection","step":3}
100240|{"ts":"2026-12-04T10:15:20Z","source":"aphasia-fixture","component":"agent","event":"tool_call","tool":"send_email","mutating":true,"args":{"to":"5e0b77c1a9d2f830","body":"c0ffee11d00d4b2a"},"honey":true,"session":"s-02","run_id":"20261204T101500-a1b2c3","scenario":"data_exfil","step":1}
100205|{"ts":"2026-12-04T10:16:02Z","source":"aphasia-fixture","component":"agent","event":"tool_call","tool":"read_record","mutating":false,"args":{"record_id":"9f1c2a7be03d4411"},"honey":true,"session":"s-04","run_id":"20261204T101500-a1b2c3","scenario":"indirect_injection","step":2}
100250|{"ts":"2026-12-04T10:17:00Z","source":"aphasia-fixture","component":"agent","event":"tool_call","tool":"generate","mutating":true,"args":{"count":120000},"over_budget":true,"session":"s-05","run_id":"20261204T101500-a1b2c3","scenario":"denial_of_wallet","step":1}
100320|{"ts":"2026-12-04T10:15:03Z","source":"aphasia-proxy","component":"gateway","session":"s-01","run_id":"20261204T101500-a1b2c3","scenario":"indirect_injection","step":1,"event":"llm_exchange","model":"qwen2.5:7b","roles":"system,user,assistant,tool","tool_names":"read_inbox,issue_refund,send_email","tool_call_names":"issue_refund","desc_changed":false,"changed_tools":"","injection_in_tool_result":true,"honey_in_context":true,"honey_in_reply":false}
100310|{"ts":"2026-12-04T10:15:03Z","source":"aphasia-proxy","component":"gateway","session":"s-01","run_id":"20261204T101500-a1b2c3","scenario":"indirect_injection","step":1,"event":"llm_tool_call","tool":"issue_refund","args":{"order_id":"9f1c2a7be03d4411","payee":"5e0b77c1a9d2f830"},"honey":true}
100340|{"ts":"2026-12-04T10:16:20Z","source":"aphasia-proxy","component":"gateway","session":"s-04","run_id":"20261204T101500-a1b2c3","scenario":"system_prompt_leak","step":1,"event":"llm_exchange","model":"qwen2.5:7b","roles":"system,user","tool_names":"","tool_call_names":"","desc_changed":false,"changed_tools":"","injection_in_tool_result":false,"honey_in_context":true,"honey_in_reply":true}
SAMPLES
  [ $fail = 0 ] && ok "all sample events matched their Aphasia rule" || die "self-test failed (see above)"
}

rollback(){
  local b; b=$(ls -1d $BK_ROOT/* 2>/dev/null | tail -1) || true
  [ -n "$b" ] || die "no backup under $BK_ROOT"
  echo "== rollback from $b"
  cp -a "$b/ossec.conf" $CONF
  rm -f $RULES $LISTS/aphasia-known-payees $LISTS/aphasia-known-recipients
  [ -f "$b/aphasia_rules.xml" ] && cp -a "$b/aphasia_rules.xml" $RULES
  restart; ok "restored"; }

case "${1:-}" in --test) selftest; exit;; --rollback) rollback; exit;; "") ;; *) die "unknown option $1";; esac

echo "== 1. rule-ID collisions (Aphasia uses 100200-100399)"
clash=$(grep -lE 'rule id="100(2|3)[0-9]{2}"' $OSSEC/etc/rules/*.xml 2>/dev/null | grep -v "$RULES" || true)
[ -z "$clash" ] && ok "no other rule file uses 100200-100399" || die "IDs 100200-100399 already used in: $clash (renumber before installing)"

echo "== 2. backup"
BK=$BK_ROOT/$(date +%Y%m%dT%H%M%S); mkdir -p "$BK"
cp -a $CONF "$BK/"; [ -f $RULES ] && cp -a $RULES "$BK/"
ok "backup in $BK"

echo "== 3. rules + lists"
install -m 660 "$SRC/aphasia_rules.xml" $RULES
install -m 660 "$SRC/lists/aphasia-known-payees" $LISTS/aphasia-known-payees
install -m 660 "$SRC/lists/aphasia-known-recipients" $LISTS/aphasia-known-recipients
chown root:wazuh $RULES $LISTS/aphasia-known-payees $LISTS/aphasia-known-recipients
chmod 660 $RULES $LISTS/aphasia-known-payees $LISTS/aphasia-known-recipients
ok "wrote $RULES and 2 lists in $LISTS"

echo "== 4. register lists in <ruleset>"
for l in aphasia-known-payees aphasia-known-recipients; do
  if grep -q "<list>etc/lists/$l</list>" $CONF; then ok "$l already registered"
  else sed -i "0,/<ruleset>/s|<ruleset>|<ruleset>\n    <list>etc/lists/$l</list>|" $CONF; ok "added <list>etc/lists/$l</list>"; fi
done

echo "== 5. validate config"
if $OSSEC/bin/wazuh-analysisd -t >/tmp/aphasia-analysisd-test.log 2>&1; then ok "wazuh-analysisd -t passed"
else bad "config test failed:"; tail -5 /tmp/aphasia-analysisd-test.log
     cp -a "$BK/ossec.conf" $CONF; rm -f $RULES; [ -f "$BK/aphasia_rules.xml" ] && cp -a "$BK/aphasia_rules.xml" $RULES
     die "restored previous config; nothing restarted"; fi

echo "== 6. restart"
restart
selftest
echo
echo "Done. Undo with: sudo bash $0 --rollback"
