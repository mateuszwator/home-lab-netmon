#!/usr/bin/env bash
# Instalacja kopii zapasowej na pendrive (min. 8 GB).
# Ustaw DEV na swój pendrive (ls -l /dev/disk/by-id/ | grep usb), a 058f/6387 w regułach udev
# na jego idVendor/idProduct (lsusb).
#  - przygotowuje pendrive (USUWA jego zawartość) i robi pierwszą kopię (kilka-kilkanaście minut),
#  - potem kopia co niedzielę o 3:00 (przed aktualizacjami),
#  - pendrive usypiany, gdy nic na nim nie robimy (dioda może wtedy gasnąć; zależy od pendrive'a).
# Uruchomienie: sudo bash ~/backup-setup.sh       Wycofanie: sudo bash ~/backup-setup.sh --undo
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Uruchom przez sudo"; exit 1; }
DEV=/dev/disk/by-id/usb-Generic_Flash_Disk_XXXXXXXX-0:0
RULE=/etc/udev/rules.d/90-pi-backup-usb.rules

if [ "${1:-}" = "--undo" ]; then
  systemctl disable --now pi-backup.timer 2>/dev/null || true
  rm -f /etc/systemd/system/pi-backup.service /etc/systemd/system/pi-backup.timer /usr/local/sbin/pi-backup /etc/pi-backup.conf "$RULE"
  systemctl daemon-reload; udevadm control --reload
  echo "Usunięto (zawartość pendrive'a zostaje)."
  exit 0
fi

command -v sfdisk >/dev/null && command -v mkfs.vfat >/dev/null && command -v mkfs.ext4 >/dev/null \
  || { echo "Brak narzędzi (fdisk/dosfstools/e2fsprogs)"; exit 1; }
[ -b "$DEV" ] || { echo "Nie widzę pendrive'a $DEV"; exit 1; }

install -m 755 "$(dirname "$0")/pi-backup" /usr/local/sbin/pi-backup
echo "DEV=$DEV" > /etc/pi-backup.conf

cat > /etc/systemd/system/pi-backup.service <<'EOF'
[Unit]
Description=Kopia zapasowa Pi na pendrive
After=pihole-FTL.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/pi-backup
Nice=10
IOSchedulingClass=idle
EOF

cat > /etc/systemd/system/pi-backup.timer <<'EOF'
[Unit]
Description=Kopia zapasowa Pi co niedzielę o 3:00

[Timer]
OnCalendar=Sun *-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
EOF

# usypianie pendrive'a, gdy nieużywany (tylko ten model; ESP32 na USB bez zmian)
cat > "$RULE" <<'EOF'
ACTION=="add", SUBSYSTEM=="usb", ATTR{idVendor}=="058f", ATTR{idProduct}=="6387", TEST=="power/control", ATTR{power/control}="auto", ATTR{power/autosuspend_delay_ms}="5000"
ACTION=="add", SUBSYSTEM=="scsi", ENV{DEVTYPE}=="scsi_device", SUBSYSTEMS=="usb", ATTRS{idVendor}=="058f", ATTRS{idProduct}=="6387", ATTR{power/control}="auto", ATTR{power/autosuspend_delay_ms}="5000"
# bez sprawdzania co 2 s, czy włożono nośnik (to budziło pendrive)
ACTION=="add", SUBSYSTEM=="block", KERNEL=="sd?", SUBSYSTEMS=="usb", ATTRS{idVendor}=="058f", ATTRS{idProduct}=="6387", ATTR{events_poll_msecs}="0"
EOF
udevadm control --reload
for b in /sys/block/sd?; do case "$(readlink -f "$b")" in *1-1.1*) echo 0 > "$b/events_poll_msecs";; esac; done

systemctl daemon-reload
/usr/local/sbin/pi-backup --init
echo "Pierwsza kopia (może potrwać 5-15 min)..."
systemctl start pi-backup.service
systemctl enable --now pi-backup.timer >/dev/null
cat /var/lib/pi-backup/status

# uśpij pendrive teraz (bez wyjmowania)
for d in /sys/bus/usb/devices/*; do
  [ "$(cat $d/idVendor 2>/dev/null)" = 058f ] && [ "$(cat $d/idProduct 2>/dev/null)" = 6387 ] && {
    echo 5000 > $d/power/autosuspend_delay_ms; echo auto > $d/power/control; }
done
for s in /sys/bus/scsi/devices/*:*:*:*; do
  case "$(readlink -f "$s")" in *1-1.1*) echo 5000 > "$s/power/autosuspend_delay_ms"; echo auto > "$s/power/control";; esac
done
echo "OK: kopia co niedzielę 3:00. Stan: cat /var/lib/pi-backup/status, log: journalctl -u pi-backup"
