#!/usr/bin/env bash
# Instaluje strażnika usług (net-watchdog) uruchamianego co minutę.
# Uruchomienie: sudo bash ~/net-watchdog-setup.sh      Wycofanie: sudo bash ~/net-watchdog-setup.sh --undo
# Podgląd napraw: journalctl -u net-watchdog -p warning
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Uruchom przez sudo"; exit 1; }

if [ "${1:-}" = "--undo" ]; then
  systemctl disable --now net-watchdog.timer 2>/dev/null || true
  rm -f /etc/systemd/system/net-watchdog.service /etc/systemd/system/net-watchdog.timer /usr/local/bin/net-watchdog
  systemctl daemon-reload
  echo "Usunięto."
  exit 0
fi

install -m 755 "$(dirname "$0")/net-watchdog" /usr/local/bin/net-watchdog

cat > /etc/systemd/system/net-watchdog.service <<'EOF'
[Unit]
Description=Strażnik usług Pi (Pi-hole, Unbound, sieć)
After=network-online.target pihole-FTL.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/net-watchdog
# zwykłe przebiegi bez wpisów w logu; naprawy (<4>) zostają
LogLevelMax=notice
EOF

cat > /etc/systemd/system/net-watchdog.timer <<'EOF'
[Unit]
Description=Strażnik usług Pi co minutę

[Timer]
OnBootSec=3min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now net-watchdog.timer >/dev/null
echo "OK: strażnik działa co minutę. Test (nic nie naprawia):"
/usr/local/bin/net-watchdog --dry
