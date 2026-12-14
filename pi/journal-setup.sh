#!/usr/bin/env bash
# Logi systemowe zapisywane na kartę (przeżywają restart), z limitem 30 MB.
#  - zapis paczkami co 15 min (błędy krytyczne od razu), najstarsze wpisy usuwane po przekroczeniu limitu,
#  - pi-status: bez wpisów "uruchomiony/zakończony" co minutę, zostają tylko jego ostrzeżenia.
# Uruchomienie: sudo bash ~/journal-setup.sh      Wycofanie: sudo bash ~/journal-setup.sh --undo
# Podgląd: journalctl --list-boots   journalctl -b -1 (poprzedni start)   journalctl --disk-usage
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Uruchom przez sudo"; exit 1; }
J=/etc/systemd/journald.conf.d/99-persistent.conf
Q=/etc/systemd/system/pi-status.service.d/10-quiet.conf

if [ "${1:-}" = "--undo" ]; then
  rm -f "$J" "$Q"
  systemctl daemon-reload
  systemctl restart systemd-journald
  echo "Przywrócono logi tylko w RAM (zapisane logi zostają w /var/log/journal; usuń: sudo journalctl --vacuum-size=1M)."
  exit 0
fi

mkdir -p "$(dirname "$J")" "$(dirname "$Q")"
cat > "$J" <<'EOF'
# Nadpisuje 40-rpi-volatile-storage.conf (logi tylko w RAM)
[Journal]
Storage=persistent
SystemMaxUse=30M
SystemMaxFileSize=5M
MaxRetentionSec=1month
SyncIntervalSec=15m
EOF

cat > "$Q" <<'EOF'
[Service]
# bez "Starting/Finished" co minutę; ostrzeżenia skryptu (<4>) zostają
LogLevelMax=notice
EOF

systemctl daemon-reload
systemctl restart systemd-journald
journalctl --flush
sleep 1
echo "OK: $(journalctl --disk-usage)"
ls -d /var/log/journal/*/ >/dev/null 2>&1 && echo "OK: logi zapisują się w /var/log/journal"
if systemctl is-active --quiet rsyslog 2>/dev/null; then
  echo "UWAGA: działa rsyslog (osobne pliki w /var/log). Daj znać, przy okazji to ograniczymy."
fi
