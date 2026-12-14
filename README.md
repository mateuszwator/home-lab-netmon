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
- Named devices persist across reboots (stored in NVS with their last IP), so Wake-on-LAN works even if the PC is off when the ESP32 starts.
- Wi-Fi repeater handling: repeaters that use MAC-NAT (one proxy MAC for every client behind them) are detected automatically, and devices behind them are matched by IP.
- Wi-Fi roaming: sticks to a preferred access point (BSSID) or the strongest one, and logs access point changes.
- Wi-Fi survey on the dashboard: nearby networks, channels and signal quality.

## Raspberry Pi scripts (`pi/`, Python / Bash)
- `pi-status`: runs every minute from a systemd timer. Collects Pi health (temperature, throttling, services, Pi-hole stats, public IP / CGNAT detection) and pushes it to the ESP32. It is also a watchdog: before resetting the ESP32 over USB it sends `ping` over serial, and if the board answers `pong`, the problem is the network path and the board is left alone.
- `pihole-ctl`: small localhost-only HTTP helper to pause/resume Pi-hole blocking from the dashboard (reachable only through the VPN reverse proxy).
- `esp-flash`, `esp-log`: flash firmware and read logs of the ESP32 connected to the Pi's USB (DTR/RTS handling so opening the port does not reset the board).
- `dhcp-enable.sh`, `dhcp-disable.sh`: move DHCP from the ISP router to Pi-hole (static IP for the Pi, reservations, firewall rule) and roll it back.
- `leds-setup.sh`: Pi LEDs off at night (systemd timer); Ethernet port LEDs optionally off (`--rj45-off`, applied at next boot).
- `net-watchdog` + `net-watchdog-setup.sh`: service watchdog run every minute. Restarts Pi-hole if it stops answering, restarts Unbound if upstream resolution fails while the internet is up, and reconnects the network if the router is unreachable. Each repair is rate-limited; only repairs are logged. (The hardware watchdog for full system hangs is already enabled by Raspberry Pi OS.)
- `pi-backup` + `backup-setup.sh`: weekly backup to a USB stick kept in the Pi. Makes a bootable clone of the system (rsync, only changes; consistent SQLite copies of Pi-hole databases; partition IDs rewritten so the clone boots on its own) plus an archive of settings (Pi-hole Teleporter, configs, scripts). If the SD card dies, remove it and the Pi boots from the stick. Status is shown on the dashboard.
- `pendrive-sleep.sh`: lets the backup stick autosuspend when idle (disables media-change polling, which otherwise keeps it awake).
- `journal-setup.sh`: persistent system logs capped at 30 MB, flushed to the SD card every 15 minutes, routine timer noise filtered out.

## Stack
ESP32, Raspberry Pi 4 (Debian), Pi-hole + Unbound (recursive DNSSEC resolver), Tailscale, systemd, UFW.

## Build
1. Copy `esp32-netmon/secrets.example.h` to `secrets.h` and fill in your Wi-Fi credentials.
2. Set your devices in `esp32-netmon/config.h`.
3. `arduino-cli compile --fqbn esp32:esp32:esp32:PartitionScheme=min_spiffs esp32-netmon`

## Security notes
- The dashboard has no login. It is meant to be reachable only from the LAN and through the VPN (HTTPS via `tailscale serve`). Do not expose it to the internet.
- The backup stick holds a full copy of the Pi, including its Tailscale key and passwords. Treat it like the SD card: keep it in the Pi, not in a pocket.
- No secrets in this repository. Wi-Fi credentials live in the git-ignored `secrets.h`, and the Pi-hole app password is in a file on the Pi.
