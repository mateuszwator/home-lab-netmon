#!/usr/bin/env bash
# Diody Raspberry Pi:
#  - czerwona (PWR) i zielona (ACT): wyłączone w nocy (22:00-7:00), w dzień normalnie,
#  - diody gniazda RJ45: świecą normalnie; opcjonalnie wyłączone na stałe (--rj45-off;
#    Pi 4 ustawia je tylko przy starcie, więc zmiana działa po najbliższym restarcie Pi).
# Uruchomienie: sudo bash ~/leds-setup.sh       Wycofanie: sudo bash ~/leds-setup.sh --undo
# RJ45: sudo bash ~/leds-setup.sh --rj45-on | --rj45-off   (bez restartu teraz; zadziała po następnym)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Uruchom przez sudo"; exit 1; }
CFG=/boot/firmware/config.txt

if [ "${1:-}" = "--rj45-on" ]; then
  sed -i '/# pi-leds: diody RJ45 wyłączone/,+2d' "$CFG"
  grep -q 'eth_led' "$CFG" && { echo "W $CFG zostały inne wpisy eth_led, sprawdź ręcznie"; exit 1; }
  echo "OK: diody RJ45 zaświecą po najbliższym restarcie Pi (nie restartuję teraz)."
  exit 0
fi
if [ "${1:-}" = "--rj45-off" ]; then
  grep -q 'eth_led0=4' "$CFG" || printf '\n# pi-leds: diody RJ45 wyłączone\ndtparam=eth_led0=4\ndtparam=eth_led1=4\n' >> "$CFG"
  echo "OK: diody RJ45 zgasną po najbliższym restarcie Pi (nie restartuję teraz)."
  exit 0
fi

if [ "${1:-}" = "--undo" ]; then
  systemctl disable --now pi-leds.timer 2>/dev/null || true
  rm -f /etc/systemd/system/pi-leds.service /etc/systemd/system/pi-leds.timer /usr/local/bin/pi-leds
  systemctl daemon-reload
  sed -i '/# pi-leds: diody RJ45 wyłączone/,+2d' "$CFG"
  echo 1 > /sys/class/leds/PWR/brightness; echo default-on > /sys/class/leds/PWR/trigger
  echo mmc0 > /sys/class/leds/ACT/trigger
  echo "Przywrócono. Diody RJ45 zaświecą po restarcie Pi."
  exit 0
fi

cat > /usr/local/bin/pi-leds <<'EOF'
#!/usr/bin/env bash
# pi-leds on|off|auto  (auto: wyłączone od NIGHT_FROM do NIGHT_TO)
NIGHT_FROM=22; NIGHT_TO=7
mode=${1:-auto}
if [ "$mode" = auto ]; then
  h=$((10#$(date +%H)))
  if [ $h -ge $NIGHT_FROM ] || [ $h -lt $NIGHT_TO ]; then mode=off; else mode=on; fi
fi
if [ "$mode" = off ]; then
  echo none > /sys/class/leds/PWR/trigger; echo 0 > /sys/class/leds/PWR/brightness
  echo none > /sys/class/leds/ACT/trigger; echo 0 > /sys/class/leds/ACT/brightness
else
  echo default-on > /sys/class/leds/PWR/trigger
  echo mmc0 > /sys/class/leds/ACT/trigger
fi
EOF
chmod 755 /usr/local/bin/pi-leds

cat > /etc/systemd/system/pi-leds.service <<'EOF'
[Unit]
Description=Diody Pi: wyłączone w nocy

[Service]
Type=oneshot
ExecStart=/usr/local/bin/pi-leds auto
EOF

cat > /etc/systemd/system/pi-leds.timer <<'EOF'
[Unit]
Description=Diody Pi: przełączanie 22:00 i 7:00 (i po starcie)

[Timer]
OnBootSec=30s
OnCalendar=*-*-* 22:00:00
OnCalendar=*-*-* 07:00:00
AccuracySec=1min

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now pi-leds.timer >/dev/null
/usr/local/bin/pi-leds auto
echo "OK: PWR/ACT wyłączane 22:00-7:00 (teraz: $( [ "$(cat /sys/class/leds/PWR/brightness)" = 0 ] && echo wyłączone || echo włączone ))"
echo "Ręcznie: sudo pi-leds on / sudo pi-leds off"
