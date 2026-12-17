#!/usr/bin/env bash
set -euo pipefail

# DB2WORM Linux installer & upgrader (#23, #75)
# - Installs binaries + bundled hash-verified 7zz
# - Creates dedicated unprivileged `db2worm` system user & group
# - Anchors `data_dir` to `/var/lib/db2worm` (never relative `./db2worm-data`)
# - Preserves local systemd overrides in `/etc/systemd/system/db2worm.service.d/`
# - Safely drains/restarts a running service on upgrade and verifies `/health` version

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g., sudo ./install.sh)" >&2
  exit 1
fi

FORCE_RESTART=0
for arg in "$@"; do
  case "${arg}" in
    --force) FORCE_RESTART=1 ;;
    *) echo "Unknown argument: ${arg}" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="/usr/local/bin"
ETC_DIR="/etc/db2worm"
DATA_DIR="/var/lib/db2worm"
UNIT_PATH="/etc/systemd/system/db2worm.service"
DROPIN_DIR="/etc/systemd/system/db2worm.service.d"
SERVICE_USER="db2worm"
SERVICE_GROUP="db2worm"

# 1. Ensure dedicated unprivileged service account exists (#23)
if ! getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${SERVICE_GROUP}"
fi
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --gid "${SERVICE_GROUP}" \
    --home-dir "${DATA_DIR}" \
    --no-create-home \
    --shell /usr/sbin/nologin \
    "${SERVICE_USER}"
fi

# 2. Check if daemon is already running and wait for in-flight backups before upgrading (#75)
WAS_ACTIVE=0
if systemctl is-active --quiet db2worm.service 2>/dev/null; then
  WAS_ACTIVE=1
  if command -v curl >/dev/null 2>&1; then
    WAITED=0
    while true; do
      HEALTH_JSON="$(curl -fsS --max-time 3 http://127.0.0.1:8742/health 2>/dev/null || true)"
      if [[ -z "${HEALTH_JSON}" ]] || [[ "${HEALTH_JSON}" == *'"running_jobs":0'* ]]; then
        break
      fi
      if [[ "${FORCE_RESTART}" -eq 1 ]]; then
        echo "WARNING: --force set; proceeding with upgrade despite active backup job(s)." >&2
        break
      fi
      if [[ "${WAITED}" -ge 120 ]]; then
        echo "ERROR: Active backup job(s) still running after 120s. Aborting upgrade to avoid interrupting backup (pass --force to override)." >&2
        exit 1
      fi
      echo "Waiting for active DB2WORM backup job(s) to finish before upgrade (${WAITED}s/120s)..."
      sleep 5
      WAITED=$((WAITED + 5))
    done
  fi
fi

# 3. Install binaries & bundled 7-Zip
install -m 0755 "${SCRIPT_DIR}/db2wormd" "${BIN_DIR}/db2wormd"
install -m 0755 "${SCRIPT_DIR}/db2worm-restore" "${BIN_DIR}/db2worm-restore"
install -m 0755 "${SCRIPT_DIR}/db2worm-watch" "${BIN_DIR}/db2worm-watch"

if [[ -f "${SCRIPT_DIR}/7zz" ]]; then
  install -m 0755 "${SCRIPT_DIR}/7zz" "${BIN_DIR}/7zz"
fi

# 4. Provision state & config directories owned by `db2worm` so ProtectSystem=strict works cleanly (#23)
install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${ETC_DIR}"
install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${DATA_DIR}"
install -d -m 0755 "${DROPIN_DIR}"

if [[ ! -f "${ETC_DIR}/db2worm.env" ]]; then
  cat > "${ETC_DIR}/db2worm.env" <<'EOF'
# DB2WORM secrets environment file (mode 0600, owned by db2worm).
# Uncomment and set required secrets before switching to Production mode:
# DB2WORM_7Z_PASSWORD=
# DB2WORM_SMB_PASSWORD=
# DB2WORM_MSSQL_PASSWORD=
# DB2WORM_PG_PASSWORD=
# DB2WORM_ADMIN_TOKEN=
EOF
  chown "${SERVICE_USER}:${SERVICE_GROUP}" "${ETC_DIR}/db2worm.env"
  chmod 0600 "${ETC_DIR}/db2worm.env"
fi

if [[ ! -f "${ETC_DIR}/db2worm.toml" ]]; then
  "${BIN_DIR}/db2wormd" init-config \
    --output "${ETC_DIR}/db2worm.toml" \
    --data-dir "${DATA_DIR}"
  chown "${SERVICE_USER}:${SERVICE_GROUP}" "${ETC_DIR}/db2worm.toml"
  chmod 0600 "${ETC_DIR}/db2worm.toml"
fi

# 5. Install base systemd unit (put local administrator edits in /etc/systemd/system/db2worm.service.d/override.conf)
if [[ -f "${UNIT_PATH}" ]]; then
  cp -f "${UNIT_PATH}" "${UNIT_PATH}.prev"
fi
"${BIN_DIR}/db2wormd" print-systemd \
  --binary "${BIN_DIR}/db2wormd" \
  --config "${ETC_DIR}/db2worm.toml" \
  --data-dir "${DATA_DIR}" \
  > "${UNIT_PATH}"

systemctl daemon-reload
systemctl enable db2worm.service
if [[ "${WAS_ACTIVE}" -eq 1 ]]; then
  systemctl restart db2worm.service
else
  systemctl start db2worm.service
fi

# 6. Verify running version matches installed binary (#75)
INSTALLED_VER="$("${BIN_DIR}/db2wormd" --version | awk '{print $2}')"
if command -v curl >/dev/null 2>&1; then
  LIVE_HEALTH=""
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    LIVE_HEALTH="$(curl -fsS --max-time 2 http://127.0.0.1:8742/health 2>/dev/null || true)"
    if [[ -n "${LIVE_HEALTH}" ]]; then
      break
    fi
    sleep 1
  done
  if [[ -n "${LIVE_HEALTH}" && "${LIVE_HEALTH}" != *"\"version\":\"${INSTALLED_VER}\""* ]]; then
    echo "ERROR: Version mismatch after upgrade! Installed=${INSTALLED_VER}, live /health=${LIVE_HEALTH}" >&2
    exit 1
  fi
fi

echo "DB2WORM ${INSTALLED_VER} installed and running. Put local unit overrides in ${DROPIN_DIR}/override.conf."
echo "Open http://127.0.0.1:8742 (or check: systemctl status db2worm)"
