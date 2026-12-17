#!/usr/bin/env bash
set -euo pipefail

# DB2WORM Linux installer (installs binaries + bundled hash-verified 7zz + hardened systemd unit)
if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g., sudo ./install.sh)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="/usr/local/bin"
ETC_DIR="/etc/db2worm"
DATA_DIR="/var/lib/db2worm"

install -m 0755 "${SCRIPT_DIR}/db2wormd" "${BIN_DIR}/db2wormd"
install -m 0755 "${SCRIPT_DIR}/db2worm-restore" "${BIN_DIR}/db2worm-restore"
install -m 0755 "${SCRIPT_DIR}/db2worm-watch" "${BIN_DIR}/db2worm-watch"

if [[ -f "${SCRIPT_DIR}/7zz" ]]; then
  install -m 0755 "${SCRIPT_DIR}/7zz" "${BIN_DIR}/7zz"
fi

install -d -m 0700 "${ETC_DIR}" "${DATA_DIR}"

if [[ ! -f "${ETC_DIR}/db2worm.toml" ]]; then
  "${BIN_DIR}/db2wormd" init-config --output "${ETC_DIR}/db2worm.toml"
  chmod 0600 "${ETC_DIR}/db2worm.toml"
fi

"${BIN_DIR}/db2wormd" print-systemd \
  --binary "${BIN_DIR}/db2wormd" \
  --config "${ETC_DIR}/db2worm.toml" \
  --data-dir "${DATA_DIR}" \
  > /etc/systemd/system/db2worm.service

systemctl daemon-reload
systemctl enable --now db2worm.service

echo "DB2WORM installed and started. Open http://127.0.0.1:8742 (or check: systemctl status db2worm)"
