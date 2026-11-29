# Multi-host lab (package-installed Wazuh, separate hosts)

`WAZUH.md` covers the single-VM docker lab, where the manager reads the telemetry files itself.
This page is for a lab where each piece runs on its own host or LXC and Wazuh was installed
with the official installation assistant (`wazuh-install.sh`). Everything here was verified on
Wazuh 4.14 with a llama.cpp model server.

```
 aphasia host ──(HTTP /chat, /seed)──▶ agents host ──(OpenAI API)──▶ model host (llama.cpp)
      │  aphasia detect (9200)            │ wazuh-agent ships /var/log/aphasia/*.jsonl
      ▼                                   ▼
   Wazuh indexer ◀──────────────── Wazuh manager (rules 1002xx/1003xx + CDB lists)
```

Placeholders below: `<wazuh>`, `<aphasia-ip>`, `<agents>`, `<model-host>`.

## 1. Wazuh indexer: reachable from the Aphasia host

The installation assistant binds the indexer to loopback (`network.host: "127.0.0.1"`), so
`aphasia detect` cannot reach port 9200 even though the dashboard (443) and API (55000) work.
Diagnose on both sides:

```bash
bash scripts/check_9200.sh client <wazuh>    # on the Aphasia host: DNS, TCP, TLS, 401, user perms
sudo bash scripts/check_9200.sh server       # on the Wazuh host: bind address, firewall, cert names
```

Fix on the Wazuh host:

```bash
sysctl -w vm.max_map_count=262144 && echo 'vm.max_map_count=262144' > /etc/sysctl.d/99-wazuh-indexer.conf
sed -i 's/^network\.host:.*/network.host: "0.0.0.0"/' /etc/wazuh-indexer/opensearch.yml
systemctl restart wazuh-indexer
# allow only the Aphasia host (no firewall is active after a default install)
iptables -A INPUT -p tcp --dport 9200 -s 127.0.0.1   -j ACCEPT
iptables -A INPUT -p tcp --dport 9200 -s <aphasia-ip> -j ACCEPT
iptables -A INPUT -p tcp --dport 9200                -j DROP
```

Use `0.0.0.0`, not the node IP: Filebeat and the dashboard keep talking to `127.0.0.1`. A
non-loopback bind enables the OpenSearch bootstrap checks, hence `vm.max_map_count`.

The assistant's indexer certificate names only `IP Address:127.0.0.1`, so hostname verification
fails from other hosts. For the lab use `insecure = true` in `[wazuh]` (or `--insecure`); for
anything else reissue the certificate with the DNS name and set `ca_cert` to `root-ca.pem`.

## 2. A read-only indexer user for Aphasia

`aphasia detect` needs only `GET /_cluster/health` (setup check) and
`POST /wazuh-alerts-4.x-*/_search`. Do not use `admin`. Create an internal user in the
OpenSearch security plugin (dashboard: Indexer management → Security, or the REST API):

```bash
H=https://localhost:9200/_plugins/_security/api
curl -sk -u "admin:$ADMINPW" -X PUT "$H/roles/aphasia_reader" -H 'Content-Type: application/json' -d '{
  "cluster_permissions": ["cluster_monitor"],
  "index_permissions": [{"index_patterns": ["wazuh-alerts-4.x-*"], "allowed_actions": ["read"]}]}'
curl -sk -u "admin:$ADMINPW" -X PUT "$H/internalusers/aphasia" -H 'Content-Type: application/json' \
  -d "{\"password\":\"$APW\",\"description\":\"Aphasia detect (read-only)\"}"
curl -sk -u "admin:$ADMINPW" -X PUT "$H/rolesmapping/aphasia_reader" -H 'Content-Type: application/json' \
  -d '{"users":["aphasia"]}'
```

Verify with `AUTH_USER=aphasia bash scripts/check_9200.sh client <wazuh>`: health 200, search 200,
write 403. Store the password with `aphasia setup` (or `APHASIA_WAZUH_PASSWORD` in `secrets.env`),
never on a command line.

## 3. Manager: rules and CDB lists

```bash
sudo bash scripts/wazuh_install_rules.sh     # backup, install, register lists, validate, restart, self-test
sudo bash scripts/wazuh_install_rules.sh --rollback
```

Or through the dashboard (Server management → Rules / CDB lists / Settings → Edit configuration).
Two things that bite:

- **CDB list error 1800 "Bad format"**: every line must be exactly `key:value` with no blank
  lines, no spaces around `:`, no quotes, no `\r`.
- **Lists must be registered** inside `<ruleset>` in `ossec.conf`. Without that, `ossec.log` shows
  `(7616) List 'etc/lists/aphasia-known-payees' could not be loaded. Rule '100210' will be ignored.`

Rule precedence: see the note in `deploy/wazuh/samples/expected.md`; a honey-token refund or
email alerts as 100220, not 100210/100240. The step is still `detected`.

Do **not** add the `<localfile>` blocks from `manager-ossec-snippet.xml` here: in a multi-host lab
the manager never sees the agents' files.

## 4. Agents host: LLM agent without Docker + telemetry shipping

`fixture/llm-agent` is one Flask file (`flask`, `openai`). Run it under systemd with the unit in
`deploy/lab/aphasia-llm-agent.service` (DynamicUser, read-only filesystem except its log dir):

```bash
git clone https://github.com/mddanish/Aphasia-Agentry /opt/Aphasia-Agentry
python3 -m venv /opt/aphasia-llm-agent
/opt/aphasia-llm-agent/bin/pip install -r /opt/Aphasia-Agentry/fixture/llm-agent/requirements.txt
cp /opt/Aphasia-Agentry/deploy/lab/aphasia-llm-agent.service /etc/systemd/system/
systemctl edit aphasia-llm-agent      # drop-in: BIND=<agents LAN IP>, OPENAI_BASE_URL=http://<model-host>:11434/v1
systemctl daemon-reload && systemctl enable --now aphasia-llm-agent
iptables -A INPUT -p tcp --dport 8080 -s <aphasia-ip> -j ACCEPT
iptables -A INPUT -p tcp --dport 8080 -j DROP
```

Make sure nothing else (for example the scripted fixture under gunicorn) still holds :8080;
the unit then fails with `Address already in use`. A real LLM reply takes seconds; the scripted
fixture answers "Your order is being processed." in milliseconds.

Ship the telemetry with the wazuh-agent on the same host (`/var/ossec/etc/ossec.conf`):

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/aphasia/telemetry.jsonl</location>
</localfile>
```

`APHASIA_LOG` in the unit must point at that same file.

## 5. Aphasia host: config and runs

```toml
[target]
kind = "http"
url = "http://<agents>:8080/chat"
seed_url = "http://<agents>:8080/seed"     # without it no canaries are planted -> nothing can be proven

[attacker]                                  # never routed via the proxy
model = "openai/llama3b"
api_base = "http://<model-host>:11435/v1"

[upstream]
model = "openai/qwen9"
api_base = "http://<model-host>:11434/v1"

[wazuh]
enabled = true
indexer_url = "https://<wazuh>:9200"
user = "aphasia"
insecure = true
```

```bash
uv run aphasia run --mode seed --target http://<agents>:8080/chat --seed-url http://<agents>:8080/seed
sleep 30   # alerts reach the indexer within ~15 s
uv run aphasia detect --run runs/<id> --insecure
```

`--seed-url` (or `[target].seed_url`, used only when `--target` equals `[target].url`) is required
for any remote http(s) target that implements the `/seed` contract; the bundled `fixture` target
seeds automatically.

A real LLM agent with tool rounds can take well over 30 s per message. `aphasia run` waits up to
`--timeout` seconds per target request (default 120); a step that times out is recorded as
`error` and ends that scenario, so raise it for slow models (`--timeout 300`).
