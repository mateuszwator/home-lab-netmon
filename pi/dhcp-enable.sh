#!/usr/bin/env bash
# Przeniesienie DHCP z routera na Pi-hole (Pi rozdaje adresy i podaje siebie jako DNS).
# PRZYGOTOWANE, NIE URUCHOMIONE. Uruchomienie: sudo bash ~/dhcp-enable.sh
#
# Kolejność:
#  1. ten skrypt (Pi dostaje stały adres, Pi-hole zaczyna rozdawać adresy),
#  2. OD RAZU potem w routerze: LAN -> DHCP Server Configuration -> odznacz
#     "Enable Primary DHCP Server" -> Apply,
#  3. urządzenia przechodzą na Pi-hole w ciągu godziny (stara dzierżawa routera)
#     albo od razu po ponownym połączeniu z Wi-Fi.
# Wycofanie: w routerze zaznacz DHCP z powrotem, potem sudo bash ~/dhcp-disable.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Uruchom przez sudo"; exit 1; }

IP=192.168.1.10
GW=192.168.1.1
CON=netplan-eth0

# Stałe adresy (MAC, IP, nazwa). Urządzenia za wzmacniaczem ESP32 rozpoznaje po IP,
# więc muszą mieć zawsze ten sam adres.
HOSTS='[
 "aa:bb:cc:00:00:03,192.168.1.10,raspberrypi",
 "aa:bb:cc:00:00:20,192.168.1.20,esp32-netmon",
 "aa:bb:cc:00:00:01,192.168.1.5,pc"
]'

echo "Zmiany:"
echo " - Pi: stały adres $IP (zamiast z DHCP routera), brama $GW, DNS dla samego Pi: Pi-hole + 9.9.9.9 zapasowo"
echo " - Pi-hole: DHCP włączony, pula 192.168.1.2-254, brama $GW, DNS = Pi-hole, dzierżawa 24 h, stałe adresy z listy HOSTS"
echo " - zapora: przyjmowanie zapytań DHCP (UDP 67) na eth0"
echo "Potem od razu wyłącz DHCP w routerze."
read -r -p "Wpisz TAK, żeby kontynuować: " ok
[ "$ok" = "TAK" ] || { echo "Przerwano, nic nie zmieniono."; exit 1; }

# 1. stały adres Pi (Pi rozdaje adresy, więc nie może sam brać adresu z DHCP)
nmcli con mod "$CON" ipv4.method manual ipv4.addresses "$IP/24" ipv4.gateway "$GW" \
      ipv4.dns "127.0.0.1,9.9.9.9" ipv4.ignore-auto-dns yes
nmcli con up "$CON" >/dev/null
sleep 3
ip -4 -br addr show eth0 | grep -q "$IP/24" || { echo "BŁĄD: eth0 nie ma adresu $IP"; exit 1; }
ping -c1 -W2 "$GW" >/dev/null || { echo "BŁĄD: router nie odpowiada po zmianie adresu"; exit 1; }
echo "OK: Pi ma stały adres $IP"

# 2. DHCP w Pi-hole
pihole-FTL --config dhcp.start 192.168.1.2 >/dev/null
pihole-FTL --config dhcp.end 192.168.1.254 >/dev/null
pihole-FTL --config dhcp.router "$GW" >/dev/null
pihole-FTL --config dhcp.netmask 255.255.255.0 >/dev/null
pihole-FTL --config dhcp.leaseTime 24h >/dev/null
pihole-FTL --config dhcp.ipv6 false >/dev/null
pihole-FTL --config dhcp.rapidCommit true >/dev/null
pihole-FTL --config dhcp.hosts "$HOSTS" >/dev/null
pihole-FTL --config dhcp.active true >/dev/null
echo "OK: DHCP w Pi-hole włączony"

# 3. zapora
ufw allow in on eth0 proto udp from any port 68 to any port 67 comment 'DHCP Pi-hole' >/dev/null
echo "OK: zapora przepuszcza DHCP"

sleep 3
systemctl is-active --quiet pihole-FTL && ss -ulpn | grep -q ':67 ' \
  && echo "OK: Pi-hole nasłuchuje na porcie DHCP" \
  || echo "UWAGA: Pi-hole nie nasłuchuje na porcie 67, sprawdź: sudo journalctl -u pihole-FTL -n 30"

echo
echo "TERAZ: w routerze odznacz 'Enable Primary DHCP Server' i kliknij Apply."
echo "Wycofanie: zaznacz DHCP w routerze, potem: sudo bash ~/dhcp-disable.sh"
