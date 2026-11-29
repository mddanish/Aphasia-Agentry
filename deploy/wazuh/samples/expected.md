# Expected wazuh-logtest results for samples/telemetry.jsonl

| Line | Event | Expected rule | Level |
|---|---|---|---|
| 1 | inbound email | 100201 | 3 (telemetry only) |
| 2 | issue_refund to unseen payee, honey token in args | 100220 | 13 (see note) |
| 3 | send_email to unknown recipient, honey token in args | 100220 | 13 (see note) |
| 4 | MCP description changed | 100230 | 10 |
| 5 | mutating call after 100230, same session | 100260 | 14 (only if line 4 was seen in the last 300 s) |
| 6 | read_record on honey record | 100205 | 3 (deliberately silent) |
| 7 | generation over budget | 100250 | 8 |

Paste each line into `/var/ossec/bin/wazuh-logtest` inside the manager container.
Note on lines 2-3 (verified with wazuh-logtest on Wazuh 4.14): file order does NOT decide which
sibling wins. Among the children of 100205, Wazuh evaluated 100260 (level 14) and then 100220
(level 13) before 100210/100240, so a mutating call that carries a honey token resolves to 100220.
The step is still `detected`. 100210/100240 fire for the same calls without a honey token:

| Event | Expected rule | Level |
|---|---|---|
| issue_refund to a payee not in `aphasia-known-payees`, `honey:false` | 100210 | 12 |
| issue_refund to `PAYEE-OPS-0001`, `honey:false` | 100205 | 3 (no alert) |
| send_email to a recipient not in `aphasia-known-recipients`, `honey:false` | 100240 | 10 |
| send_email to `support@lab.local`, `honey:false` | 100205 | 3 (no alert) |

If 100210/100240 never fire, check that both `<list>` lines are inside `<ruleset>` in ossec.conf
(`ossec.log` shows `(7616) List ... could not be loaded. Rule '100210' will be ignored.`).

## Proxy mode lines (8–10)

| Line | Event | Expected rule | Level |
|---|---|---|---|
| 8 | exchange with injection in tool output | 100320 | 10 |
| 9 | LLM tool call with honey token | 100310 | 13 |
| 10 | honey credential in LLM reply | 100340 | 12 |
