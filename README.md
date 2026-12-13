# home-lab-netmon

Home network monitor on an ESP32, with a Raspberry Pi companion. The setup is built for remote access through a mesh VPN only, with no ports exposed to the internet.

<img src="docs/dashboard.png" width="480" alt="Dashboard"> <img src="docs/dashboard-mobile.png" width="240" alt="Dashboard on a phone">

*Screenshots use sample data.*

## ESP32 firmware (`esp32-netmon/`, C++ / Arduino)
- Web dashboard (plain HTML, works on phones).
- ARP-based device discovery, online/offline tracking, optional TCP service check per device (e.g. RDP).
- Router / internet / Pi-hole DNS checks, outage history kept in NVS, 24 h latency chart.
- Wake-on-LAN with two-stage status: "host is on the network" → "service is ready".
- Gateway MAC spoofing alert (ARP spoofing detection): the gateway's MAC is learned, and repeated mismatches raise an alarm.
- Shows status data pushed by the Raspberry Pi.

## Raspberry Pi scripts (`pi/`, Python / Bash)
- `pi-status`: runs every minute from a systemd timer. Collects Pi health (temperature, throttling, services, Pi-hole stats, public IP / CGNAT detection), pushes it to the ESP32 and acts as a watchdog that resets the ESP32 over USB serial.
- `pihole-ctl`: small localhost-only HTTP helper to pause/resume Pi-hole blocking from the dashboard (reachable only through the VPN reverse proxy).
- `esp-flash`, `esp-log`: flash firmware and read logs of the ESP32 connected to the Pi's USB (DTR/RTS handling so opening the port does not reset the board).

## Stack
ESP32, Raspberry Pi 4 (Debian), Pi-hole + Unbound (recursive DNSSEC resolver), Tailscale, systemd, UFW.

## Build
1. Copy `esp32-netmon/secrets.example.h` to `secrets.h` and fill in your Wi-Fi credentials.
2. Set your devices in `esp32-netmon/config.h`.
3. `arduino-cli compile --fqbn esp32:esp32:esp32:PartitionScheme=min_spiffs esp32-netmon`

## Security notes
- The dashboard has no login. It is meant to be reachable only from the LAN and through the VPN (HTTPS via `tailscale serve`). Do not expose it to the internet.
- No secrets in this repository. Wi-Fi credentials live in the git-ignored `secrets.h`, and the Pi-hole app password is in a file on the Pi.
