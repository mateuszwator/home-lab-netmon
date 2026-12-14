#pragma once
#include <Arduino.h>
#include <IPAddress.h>

// ======================= URZĄDZENIA =======================
// Urządzenia w sieci są wykrywane SAME (skan ARP co SCAN_INTERVAL_MS).
// Nazwy, Wake-on-LAN i alerty ustawiasz na stronie ("edytuj"), zapisują się w ESP32.
// Poniżej tylko ustawienia startowe dla znanych urządzeń (rozpoznawanych po MAC).

struct KnownDevice {
  const char* mac;
  const char* name;
  bool        wake;     // przycisk "Obudź"
  bool        alerts;   // zdarzenie, gdy przestanie odpowiadać
  uint16_t    port;     // port TCP do sprawdzania usługi (3389 = pulpit zdalny), 0 = brak
};

static const KnownDevice KNOWN_DEVICES[] = {
  {"AA:BB:CC:00:00:01", "PC",                   true,  false, 3389},
  {"AA:BB:CC:00:00:03", "Raspberry Pi",         false, true,  0},
};

// Raspberry Pi z Pi-hole: test DNS idzie na aktualny IP urządzenia z tymi MAC-ami.
static const char* const PI_MACS[] = {"AA:BB:CC:00:00:02", "AA:BB:CC:00:00:03"};
static const IPAddress PI_IP(192, 168, 1, 10);   // zapasowo, zanim Pi zostanie wykryte

// Link do panelu Pi-hole na stronie (działa, gdy wchodzisz przez adres Tailscale)
#define PIHOLE_URL "/admin/"

// ======================= INFRASTRUKTURA =======================
static const IPAddress INET_IP(1, 1, 1, 1);        // test internetu (ping)
#define DNS_TEST_HOST   "google.com"               // test DNS w Pi-hole
#define ROUTER_TCP_PORT 80                         // router = brama z DHCP; gdy nie odpowiada na ping, sprawdzany ten port

// DNS samego ESP32 (celowo nie Pi-hole, żeby działał też, gdy Pi padnie)
#define ESP_DNS1 1, 1, 1, 1
#define ESP_DNS2 9, 9, 9, 9

// ======================= CZASY =======================
#define CHECK_INTERVAL_MS 30000UL     // router / internet / Pi-hole DNS
#define FAILS_TO_ALERT    3           // ile nieudanych prób z rzędu = awaria
#define SCAN_INTERVAL_MS  60000UL     // co ile skan całej sieci
#define MISSED_OFFLINE    3           // ile sprawdzeń bez odpowiedzi z rzędu = urządzenie offline
#define FAST_CHECK_MS     20000UL     // urządzenia z nazwą sprawdzane dodatkowo co tyle (offline po ~1 min)
#define MAX_HOSTS         64          // ile urządzeń pamiętać
#define FORGET_AFTER_S    (7UL * 24 * 3600)   // urządzenia bez nazwy offline dłużej niż tyle znikają z listy
#define WAKE_WATCH_MS     180000UL    // jak długo po WoL czekać, aż urządzenie wstanie
#define WAKE_PROBE_MS     5000UL      // co ile je wtedy sprawdzać
#define WIFI_RESTART_MS   900000UL    // restart ESP32 po 15 min bez Wi-Fi
#define MAX_EVENTS        40          // ile zdarzeń pamiętać
#define MAX_OUTAGES       30          // ile ostatnich przerw pamiętać (zapisywane w ESP32, przeżywają restart)
#define HIST_STEP_S       300         // wykres opóźnienia internetu: przedziały po 5 min...
#define HIST_SLOTS        288         // ...288 przedziałów = 24 h (tylko w RAM, znika po restarcie)
#define WIFI_BSSID        ""   // MAC punktu dostępu, z którym ESP32 ma się łączyć (np. router obok), "" = najsilniejszy
#define ROAM_CHECK_MS    300000UL    // co ile sprawdzać, czy jest silniejszy punkt dostępu (tylko przy słabym sygnale)
#define ROAM_RSSI         -75         // słabszy sygnał niż tyle dBm = szukaj lepszego punktu
#define ROAM_MARGIN       10          // przełącz, gdy inny punkt tej sieci jest silniejszy o tyle dBm
#define PI_STALE_S        180        // stan Raspberry Pi starszy niż tyle = "brak danych"

#define TZ_INFO "CET-1CEST,M3.5.0,M10.5.0/3"   // czas polski

// ======================= SPRZĘT =======================
#define WAKE_BUTTON_PIN 0   // przycisk BOOT: przytrzymaj ~1-2 s = obudź pierwsze urządzenie z WoL
#define LED_PIN         2   // dioda: świeci = coś leży, miga = brak Wi-Fi
#define HOSTNAME        "esp32-netmon"
