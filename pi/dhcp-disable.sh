#!/usr/bin/env bash
# Wycofanie DHCP z Pi-hole (powrót do DHCP w routerze).
# NAJPIERW zaznacz w routerze "Enable Primary DHCP Server" i kliknij Apply, potem:
#   sudo bash ~/dhcp-disable.sh            (Pi zostaje ze stałym adresem 192.168.1.10)
#   sudo bash ~/dhcp-disable.sh --auto-ip  (Pi znowu bierze adres z routera, rezerwacja .145 w routerze)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Uruchom przez sudo"; exit 1; }

pihole-FTL --config dhcp.active false >/dev/null
echo "OK: DHCP w Pi-hole wyłączony"

ufw --force delete allow in on eth0 proto udp from any port 68 to any port 67 >/dev/null 2>&1 \
  && echo "OK: reguła DHCP usunięta z zapory" || echo "(reguły DHCP w zaporze nie było)"

if [ "${1:-}" = "--auto-ip" ]; then
  nmcli con mod netplan-eth0 ipv4.method auto ipv4.addresses "" ipv4.gateway "" ipv4.dns "" ipv4.ignore-auto-dns no
  nmcli con up netplan-eth0 >/dev/null
  echo "OK: Pi bierze adres z DHCP routera"
fi
echo "Urządzenia przejdą na DHCP routera najpóźniej po ok. 21 h (koniec dzierżawy z Pi-hole)."
echo "Szybciej: wyłącz i włącz Wi-Fi w urządzeniu albo odłącz i podłącz kabel."
