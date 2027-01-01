#!/bin/sh
set -eu

echo "[start] render config"
python3 - <<'PY'
import os, yaml
p = "/opt/tapapp/config.yaml"
c = yaml.safe_load(open(p))
c["server"]["host"] = "127.0.0.1"
c["server"]["port"] = 19114
c["server"]["auth_token_hex"] = os.environ["CLIENT_TOKEN_HEX"]
r = c.setdefault("resin", {})
ph = r.setdefault("passwords_hex", {})
ph["A"] = os.environ["RESIN_A_HEX"]
ph["B"] = os.environ["RESIN_B_HEX"]
with open(p, "w") as f:
    yaml.safe_dump(c, f, sort_keys=False, allow_unicode=True)
print("[start] config rendered: host=%s port=%s" % (c["server"]["host"], c["server"]["port"]))
PY

mkdir -p /opt/tapapp/state /etc/iroh-router
printf '%s\n' "$PG_DSN" > /opt/tapapp/state/pg.dsn
chmod 600 /opt/tapapp/state/pg.dsn || true
printf '%s\n' "$EDGE_KEY" > /etc/iroh-router/edge.key
chmod 600 /etc/iroh-router/edge.key || true

echo "[start] edge"
IROH_NODE_NAME="${IROH_NODE_NAME:-tapnode10}" \
IROH_KEY_PATH=/etc/iroh-router/edge.key \
IROH_ALLOW_TARGETS='127.0.0.1:*,localhost:*' \
IROH_HUB="$IROH_HUB" \
IROH_EDGE_TOKEN="$IROH_EDGE_TOKEN" \
RUST_LOG="${RUST_LOG:-iroh_router=info,warn}" \
  /usr/local/bin/iroh-router edge > /tmp/edge.log 2>&1 &
echo "[start] edge pid $!"

echo "[start] probe on ${PORT:-19113}"
python3 /opt/probe.py > /tmp/probe.log 2>&1 &
echo "[start] probe pid $!"

cd /opt/tapapp
exec python3 run.py --force
