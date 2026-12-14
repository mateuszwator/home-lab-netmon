#!/usr/bin/env bash
# Usypianie pendrive'a z kopią (058f:6387) po 5 s bezczynności: teraz i po każdym starcie.
# Uruchomienie: sudo bash ~/pendrive-sleep.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Uruchom przez sudo"; exit 1; }
cat > /etc/udev/rules.d/90-pi-backup-usb.rules <<'R'
ACTION=="add", SUBSYSTEM=="usb", ATTR{idVendor}=="058f", ATTR{idProduct}=="6387", TEST=="power/control", ATTR{power/control}="auto", ATTR{power/autosuspend_delay_ms}="5000"
ACTION=="add", SUBSYSTEM=="scsi", ENV{DEVTYPE}=="scsi_device", SUBSYSTEMS=="usb", ATTRS{idVendor}=="058f", ATTRS{idProduct}=="6387", ATTR{power/control}="auto", ATTR{power/autosuspend_delay_ms}="5000"
# bez sprawdzania co 2 s, czy włożono nośnik (to budziło pendrive)
ACTION=="add", SUBSYSTEM=="block", KERNEL=="sd?", SUBSYSTEMS=="usb", ATTRS{idVendor}=="058f", ATTRS{idProduct}=="6387", ATTR{events_poll_msecs}="0"
R
udevadm control --reload
for b in /sys/block/sd?; do case "$(readlink -f "$b")" in *1-1.1*) echo 0 > "$b/events_poll_msecs";; esac; done
for s in /sys/bus/scsi/devices/*:*:*:*; do
  case "$(readlink -f "$s")" in *1-1.1*) echo 5000 > "$s/power/autosuspend_delay_ms"; echo auto > "$s/power/control";; esac
done
sleep 12
for d in /sys/bus/usb/devices/*; do
  [ "$(cat $d/idVendor 2>/dev/null)" = 058f ] && echo "pendrive: $(cat $d/power/runtime_status) (suspended = uśpiony)"
done
