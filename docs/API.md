# KVM Edge's API, and metrics for Prometheus

The web UI's pages use a JSON API, and scripts can use it the same way. [`openapi.json`](openapi.json) describes every route: what each takes, with its fields' types, and what the audit log calls it. The web UI serves the same description at `/api/openapi.json`, and `python3 app.py --openapi` prints it. It's built from the web UI's own route tables, and a test checks that this copy matches them.

## Reaching it

The web UI listens on 127.0.0.1:8080 on the host. From another computer, open the [SSH tunnel](../README.md#open-the-ui) first:

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8080:127.0.0.1:8080 admin@debian-host
```

The rules:

- **Without a sign-in account**, requests through the tunnel are answered as they are for the browser.
- **With an account**, sign in first:
  1. `POST /api/session` with the username and password;
  2. `POST /api/session/verify` with the authenticator's code;
  3. send back the `kvmedge_session` cookie the server sets.

  The code is needed every time, so this suits scripts run by a person. (In the browser, a [sign-in provider](../README.md#several-accounts-and-roles) can stand in for the password; scripts use an API token instead.)
- **With an API token**, for unattended scripts and services: send `Authorization: Bearer kvme_…` with each request, and no cookie. An owner makes tokens under **Remote access → API tokens**, and the token is shown only once.
  - **Role:** each token has one, admin, operator, backup operator or viewer, and can do what an account with that role can.
  - **Limits:** a token can be limited to some VMs and stacks. It can then only make requests about those. `GET /api/vms` and `GET /api/docker` list only those, and anything else is refused with 403.
  - **Rotating:** gives a new secret, and the old one can keep working for up to a week while you switch.
  - **Records:** the audit log names the token. Wrong tokens count against the same limit as wrong passwords.
  - **What tokens can't do:** use the account pages, or manage accounts and tokens.

  For scraping `/metrics` there's also the [metrics token](#metrics-for-prometheus), which opens nothing else.
- **Writes** (POST and PUT) made with a cookie must carry an `Origin` header with the address used, such as `http://127.0.0.1:8080`, which is how the API refuses requests from other sites. With an API token they needn't, since a browser can't send another site's token. They take a JSON body unless the description says otherwise.
- **Roles:** an account or token gets 403, with the reason, for a request its role doesn't allow. A route not in `kvmedge/roles.py` is for admins.
- **Dangerous changes** need a review first: deleting a VM, reverting a snapshot, deleting a volume, and the others marked in the description. Send `POST /api/preview` with the path and body, then repeat the request with the `confirm` it gives.
- **Errors** come back as `{"error": "…", "field": "…"}`, where `field` names the field when one is wrong. The agent checks every value again, and answers 409 when it refuses.
- **The audit log** records each change with the actor that made it, as it does for the browser.

## With curl

```sh
base=http://127.0.0.1:8080
jar=$(mktemp)

# Sign in (skip this without an account): the password, then the authenticator's code.
curl -s -c "$jar" -H "Origin: $base" -H 'Content-Type: application/json' \
  -d '{"username": "admin", "password": "…"}' "$base/api/session"
curl -s -b "$jar" -c "$jar" -H "Origin: $base" -H 'Content-Type: application/json' \
  -d '{"code": "123456"}' "$base/api/session/verify"

# Read: every VM and its state.
curl -s -b "$jar" "$base/api/vms" | python3 -m json.tool

# Change: start a VM.
curl -s -b "$jar" -H "Origin: $base" -H 'Content-Type: application/json' \
  -d '{"action": "start"}' "$base/api/vms/0b5e3c2a-1f4d-4e6b-9a7c-2d8e9f0a1b2c/power"

# Restart a stack.
curl -s -b "$jar" -H "Origin: $base" -H 'Content-Type: application/json' \
  -d '{"name": "shop", "action": "restart"}' "$base/api/docker/stack-action"

# Or, with an API token, no sign-in and no Origin header:
curl -s -H "Authorization: Bearer $KVM_EDGE_TOKEN" "$base/api/vms"
```

## With Python's standard library

```python
import http.cookiejar
import json
import urllib.request

BASE = "http://127.0.0.1:8080"
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(method, path, body=None):
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "Origin": BASE}
    request = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    with opener.open(request, timeout=30) as response:
        return json.loads(response.read())


# With an account: call("POST", "/api/session", {...}), then call("POST", "/api/session/verify", {"code": ...}).
for vm in call("GET", "/api/vms")["vms"]:
    print(vm["name"], vm["state"])

# A schedule: start the build VM on weekdays at 07:30.
current = call("GET", "/api/schedules")["schedules"]
keys = ("id", "name", "enabled", "kind", "target", "targetName", "action", "days", "time")
call("POST", "/api/schedules", {"schedules": [{key: item[key] for key in keys} for item in current] + [
    {"kind": "vm", "target": "0b5e3c2a-1f4d-4e6b-9a7c-2d8e9f0a1b2c", "targetName": "build", "action": "start",
     "days": [0, 1, 2, 3, 4], "time": "07:30"}]})
```

## Metrics for Prometheus

`GET /metrics` gives Prometheus' text format. The figures:

- **Usage** of the host, each VM and each container, the same as on Host → Usage:
  - `kvm_edge_cpu_percent`;
  - `kvm_edge_memory_bytes` and `kvm_edge_memory_total_bytes`;
  - `kvm_edge_disk_read_bytes_per_second` and `kvm_edge_disk_written_bytes_per_second`;
  - `kvm_edge_network_received_bytes_per_second` and `kvm_edge_network_sent_bytes_per_second`.

  They carry the labels `kind`, `name` and `key`. A figure that wasn't sampled in the last minute is left out, not reported as 0.
- **VMs:** `kvm_edge_vm_state{state=…}` is 1 for the state each VM is in. `kvm_edge_vm_vcpus` counts their vCPUs.
- **Alerts:** `kvm_edge_alerts_firing`, `kvm_edge_alerts_pending` and `kvm_edge_alert_messages_waiting`.
- **Health:** `kvm_edge_health_check{id, area, status}`, and `kvm_edge_maintenance`.
- **Scheduled actions:** `kvm_edge_schedule_enabled` and `kvm_edge_schedule_last_ok`.
- **The configuration:** `kvm_edge_config_revision`, `kvm_edge_applied_revision` and `kvm_edge_unapplied_changes`.
- **KVM Edge itself:**
  - `kvm_edge_up`, with the release as a label;
  - `kvm_edge_source_error{source, error}` for anything that couldn't be read.

All of these are the web UI's own figures, already sampled every 15 seconds. A scrape asks the agent for its status and health at most every 15 seconds, so a scrape interval of 15 to 60 seconds is right.

**The token.** On **Host → Usage**, under **Metrics for Prometheus**:
- **Make a token** shows a token once; **Revoke** ends it.
- **What it opens:** only `GET /metrics`, sent as `Authorization: Bearer …`. Anything else it's sent to answers 401.
- **Storage:** the host keeps only its SHA-256. Making a new one ends the old one. Making and revoking it are in the audit log.

**Scraping on the host.** Prometheus on the host itself reaches the web UI directly:

```yaml
scrape_configs:
  - job_name: kvm-edge
    scrape_interval: 30s
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/kvm-edge.token  # The token, readable only by Prometheus.
    static_configs:
      - targets: ["127.0.0.1:8080"]
```

**Scraping from elsewhere.** Prometheus elsewhere can scrape through [remote access](../README.md#sign-in-and-remote-access), with `scheme: https` and the remote address as the target. Remote access's address rules apply, so allow the Prometheus server's address. Or keep a tunnel open from the Prometheus host, as above.

**Grafana.** Add the Prometheus data source, then chart, for example:
- `kvm_edge_cpu_percent{kind="vm"}` for every VM's CPU;
- `sum by (name) (kvm_edge_network_received_bytes_per_second{kind="container"})` for containers' traffic;
- `kvm_edge_alerts_firing > 0` as an alert rule.
