/*
  esp32-netmon: monitor sieci domowej + automatyczne wykrywanie urządzeń + Wake-on-LAN + strona WWW

  Płytka: ESP32 Dev Module (ESP32-WROOM, 4 MB), partycje: Minimal SPIFFS (1.9MB APP with OTA)
  Biblioteki: ArduinoJson, WakeOnLan, ESPping

  Strona: http://<IP ESP32>/  (albo przez Tailscale na Pi)
  API:    GET  netmon/status
          POST netmon/wake   id=...
          POST netmon/host   id=... name=... wake=0|1 alerts=0|1 port=0..65535
          POST netmon/forget id=...
          GET  netmon/history                 (wykres 24 h + przerwy)
          POST netmon/pi     {"rows":[...]}   (stan Raspberry Pi, tylko z adresu Pi)
          POST netmon/gwaccept                (alarm podszywania: zaakceptuj nowy MAC routera)
          (POST wymaga nagłówka X-Netmon: 1)
*/
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WebServer.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <WakeOnLan.h>
#include <ESPping.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <esp_system.h>
#include <nvs.h>
#include <lwip/etharp.h>
#include <time.h>
#include <vector>
#include <array>
#include <algorithm>

#include "config.h"
#include "types.h"
#include "secrets.h"
#include "web_page.h"

#ifndef WEB_USER
#define WEB_USER "admin"
#endif
#ifndef WEB_PASS
#define WEB_PASS ""
#endif

// ============================ Czas i drobiazgi ============================

bool timeValid() { return time(nullptr) > 1700000000; }

String hhmm(time_t t) {
  if (t < 1700000000) return "?";
  struct tm tmv;
  localtime_r(&t, &tmv);
  char buf[8];
  strftime(buf, sizeof buf, "%H:%M", &tmv);
  return String(buf);
}

String nowHHMM() { return hhmm(time(nullptr)); }

String hhmmAtMs(uint32_t ms) {   // godzina chwili millis() == ms
  if (!timeValid()) return "?";
  return hhmm(time(nullptr) - (time_t)((millis() - ms) / 1000));
}

String dur(uint32_t s) {
  if (s < 60) return String(s) + " s";
  uint32_t m = s / 60;
  if (m < 60) return String(m) + " min";
  uint32_t h = m / 60;
  if (h < 24) return String(h) + " h " + String(m % 60) + " min";
  return String(h / 24) + " d " + String(h % 24) + " h";
}

String macStr(const uint8_t* m) {
  char b[18];
  snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(b);
}

bool parseMac(const char* s, uint8_t* out) {
  unsigned v[6];
  if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return false;
  for (int i = 0; i < 6; i++) out[i] = (uint8_t)v[i];
  return true;
}

void led(bool on) { digitalWrite(LED_PIN, on ? HIGH : LOW); }

// ============================ Zdarzenia ============================

std::vector<Event> events;

void logEvent(const String& m) {
  Serial.println("[EVT] " + m);
  if (events.size() >= MAX_EVENTS) events.erase(events.begin());
  events.push_back({timeValid() ? time(nullptr) : (time_t)0, millis(), m});
}

// ============================ Ustawienia (pamięć ESP32) ============================

Preferences prefs;

std::vector<std::array<uint8_t, 6>> seenMacs;   // MAC-i widziane kiedykolwiek (do wykrywania nowych)
bool seenDirty = false;

void loadSeen() {
  size_t n = prefs.getBytesLength("seen") / 6;
  seenMacs.resize(n);
  if (n) prefs.getBytes("seen", seenMacs.data(), n * 6);
}

bool wasSeen(const uint8_t* mac) {
  for (auto& m : seenMacs) if (memcmp(m.data(), mac, 6) == 0) return true;
  return false;
}

void rememberSeen(const uint8_t* mac) {
  if (wasSeen(mac)) return;
  if (seenMacs.size() >= 128) seenMacs.erase(seenMacs.begin());
  std::array<uint8_t, 6> a;
  memcpy(a.data(), mac, 6);
  seenMacs.push_back(a);
  seenDirty = true;
}

// ============================ Urządzenia (wykrywane) ============================

std::vector<Host> hosts;
String wakeId;                  // urządzenie, na które czekamy po Wake-on-LAN ("" = brak)
bool   wakeNetUp = false;       // budzone urządzenie już odpowiada w sieci (czekamy na usługę)
String   piStatus;              // ostatni stan od Raspberry Pi (JSON)
uint32_t piStatusMs = 0;

// Ochrona przed podszywaniem się pod router (ARP spoofing): pamiętamy MAC routera
// i alarmujemy, gdy pod adresem routera zaczyna odpowiadać inne urządzenie.
uint8_t gwMac[6], gwBadMac[6];
bool    gwKnown = false, gwBadSweep = false, gwGoodSweep = false, gwAlarm = false;
uint8_t gwScore = 0;            // +1 za skan z obcym MAC, -1 za skan tylko z właściwym

String hostId(const Host& h) {
  if (h.shared) return "s" + String((uint32_t)h.ip, HEX);
  char b[13];
  snprintf(b, sizeof b, "%02x%02x%02x%02x%02x%02x", h.mac[0], h.mac[1], h.mac[2], h.mac[3], h.mac[4], h.mac[5]);
  return String(b);
}

String hostLabel(const Host& h) {
  return h.name.length() ? h.name : "urządzenie " + macStr(h.mac) + " (" + h.ip.toString() + ")";
}

Host* findHost(const String& id) {
  for (auto& h : hosts) if (hostId(h) == id) return &h;
  return nullptr;
}

// Ustawienia: najpierw zapisane na stronie, potem config.h, potem domyślne.
// Format w pamięci: "<wake 0/1><alerts 0/1><nazwa>"
void loadSettings(Host& h) {
  h.isPi = false;
  for (auto m : PI_MACS) { uint8_t b[6]; if (parseMac(m, b) && !memcmp(b, h.mac, 6)) h.isPi = true; }

  const KnownDevice* known = nullptr;
  for (auto& k : KNOWN_DEVICES) {
    uint8_t b[6];
    if (parseMac(k.mac, b) && !memcmp(b, h.mac, 6)) known = &k;
  }
  // port w osobnym kluczu "p<id>" (dodany później; brak klucza = wartość z config.h)
  String pk = "p" + hostId(h);
  h.port = prefs.isKey(pk.c_str()) ? prefs.getUShort(pk.c_str(), 0) : (known ? known->port : 0);
  h.portUp = -1;

  String v = prefs.getString(hostId(h).c_str(), "");
  if (v.length() >= 2) {
    h.wake = v[0] == '1';
    h.alerts = v[1] == '1';
    h.name = v.substring(2);
    return;
  }
  h.name = ""; h.wake = false; h.alerts = false;
  if (known) { h.name = known->name; h.wake = known->wake; h.alerts = known->alerts; }
}

void saveSettings(const Host& h) {
  String v = String(h.wake ? '1' : '0') + String(h.alerts ? '1' : '0') + h.name;
  prefs.putString(hostId(h).c_str(), v);
  prefs.putUShort(("p" + hostId(h)).c_str(), h.port);
}

const char* portName(uint16_t p) {
  switch (p) {
    case 3389: return "pulpit zdalny";
    case 22:   return "SSH";
    case 80:
    case 443:  return "strona WWW";
    case 445:  return "udostępnianie plików";
    default:   return nullptr;
  }
}

String portLabel(uint16_t p) { const char* n = portName(p); return n ? String(n) : "port " + String(p); }

bool piOffline() {
  bool anyPi = false;
  for (auto& h : hosts) if (h.isPi) { anyPi = true; if (h.online) return false; }
  return anyPi;
}

IPAddress piIp() {
  for (auto& h : hosts) if (h.isPi && h.online) return h.ip;
  return PI_IP;
}

// Czy adres należy do Raspberry Pi (Pi może mieć naraz kabel i Wi-Fi, czyli dwa adresy)
bool isPiAddr(IPAddress ip) {
  for (auto& h : hosts) if (h.isPi && h.ip == ip) return true;
  return ip == PI_IP;
}

// Po starcie ESP32 lista jest pusta, a wyłączony PC nie odpowiada na skan, więc znikał razem
// z przyciskiem "Obudź". Dlatego urządzenia z nazwą (zapisane na stronie albo w config.h)
// wracają na listę od razu, z ostatnim znanym IP; Wake-on-LAN potrzebuje tylko MAC-a.
void addRestored(const uint8_t* mac) {
  for (auto& h : hosts) if (!h.shared && !memcmp(h.mac, mac, 6)) return;
  Host n;
  memcpy(n.mac, mac, 6);
  loadSettings(n);
  if (!n.name.length() && !n.wake) return;
  n.savedIp = prefs.getUInt(("i" + hostId(n)).c_str(), 0);
  n.ip = IPAddress(n.savedIp);
  n.unseen = true;
  n.missed = MISSED_OFFLINE;
  n.sinceMs = n.firstSeenMs = n.lastSeenMs = millis();
  hosts.push_back(n);
}

void restoreHosts() {
  for (auto& k : KNOWN_DEVICES) { uint8_t b[6]; if (parseMac(k.mac, b)) addRestored(b); }
  nvs_iterator_t it = nullptr;
  esp_err_t r = nvs_entry_find(NVS_DEFAULT_PART_NAME, "netmon", NVS_TYPE_STR, &it);
  while (r == ESP_OK) {
    nvs_entry_info_t info;
    nvs_entry_info(it, &info);
    uint8_t b[6];
    bool hex = strlen(info.key) == 12;
    for (int i = 0; hex && i < 6; i++) {
      char x[3] = {info.key[2 * i], info.key[2 * i + 1], 0};
      char* end;
      b[i] = (uint8_t)strtoul(x, &end, 16);
      if (*end) hex = false;
    }
    if (hex && hosts.size() < MAX_HOSTS) addRestored(b);
    r = nvs_entry_next(&it);
  }
  nvs_release_iterator(it);
  Serial.printf("[HOSTS] przywrócono %u urządzeń z nazwą\n", hosts.size());
}

// ============================ Skan ARP ============================
// Co SCAN_INTERVAL_MS pytamy (ARP) każdy adres w sieci /24 partiami po 6.
// ARP odpowiada każde podłączone urządzenie, nawet gdy jego firewall blokuje ping.


static esp_err_t arpSendCb(void* p) {
  ArpCtx* c = (ArpCtx*)p;
  etharp_cleanup_netif(c->nif);            // czyścimy cache, żeby nie liczyć starych wpisów jako "online"
  for (int i = 0; i < c->n; i++) {
    ip4_addr_t a; a.addr = c->ip[i];
    etharp_request(c->nif, &a);
  }
  return ESP_OK;
}

static esp_err_t arpReadCb(void* p) {
  ArpCtx* c = (ArpCtx*)p;
  for (int i = 0; i < c->n; i++) {
    ip4_addr_t a; a.addr = c->ip[i];
    struct eth_addr* eth = nullptr;
    const ip4_addr_t* ipr = nullptr;
    c->ok[i] = etharp_find_addr(c->nif, &a, &eth, &ipr) >= 0 && eth;
    if (c->ok[i]) memcpy(c->mac[i], eth->addr, 6);
  }
  return ESP_OK;
}

struct netif* staNetif() {
  esp_netif_t* e = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  return e ? (struct netif*)esp_netif_get_netif_impl(e) : nullptr;
}

ArpCtx   arp;
bool     batchPending = false;
uint32_t batchMs      = 0;
int      scanNext     = 0;     // 0 = brak skanu, 1..254 = następny adres
uint32_t sweepId      = 0;
uint32_t sweepStartMs = 0, lastSweepEndMs = 0;
bool     sweepSawRouter = false;
bool     firstSweepDone = false;
bool     silentBaseline = false;  // pierwsze uruchomienie: nie zgłaszaj wszystkiego jako "nowe"

void gwCheck(const uint8_t* mac) {
  if (!gwKnown) {
    memcpy(gwMac, mac, 6);
    gwKnown = true;
    prefs.putBytes("gwmac", gwMac, 6);
    logEvent("Zapamiętano adres MAC routera: " + macStr(mac));
  } else if (memcmp(mac, gwMac, 6)) {
    gwBadSweep = true;
    memcpy(gwBadMac, mac, 6);
  } else {
    gwGoodSweep = true;
  }
}

// Wzmacniacz Wi-Fi podstawia za wszystkie swoje urządzenia jeden zastępczy MAC (MAC-NAT).
// Takie MAC-i (wykryte jako "jeden MAC pod wieloma IP") pamiętamy, a urządzenia za nimi
// rozpoznajemy po IP (stałe dzięki rezerwacjom DHCP).
std::vector<std::array<uint8_t, 6>> proxyMacs;

bool isProxy(const uint8_t* m) {
  for (auto& p : proxyMacs) if (!memcmp(p.data(), m, 6)) return true;
  return false;
}

void addProxy(const uint8_t* m) {
  if (isProxy(m) || proxyMacs.size() >= 4) return;
  std::array<uint8_t, 6> a;
  memcpy(a.data(), m, 6);
  proxyMacs.push_back(a);
  prefs.putBytes("proxy", proxyMacs.data(), proxyMacs.size() * 6);
  logEvent("Wykryto wzmacniacz z zastępczym MAC " + macStr(m) + ": urządzenia za nim rozpoznawane po IP");
}

void loadProxies() {
  size_t n = prefs.getBytesLength("proxy") / 6;
  proxyMacs.resize(n);
  if (n) prefs.getBytes("proxy", proxyMacs.data(), n * 6);
}

void onSeen(IPAddress ip, const uint8_t* mac) {
  if (ip == WiFi.gatewayIP()) { sweepSawRouter = true; gwCheck(mac); }

  Host* h = nullptr;
  bool proxied = false;
  const bool px = isProxy(mac);
  if (px) {
    for (auto& x : hosts)
      if (!x.shared && x.name.length() && x.ip == ip && !isProxy(x.mac)) { proxied = true; break; }
    if (proxied) {
      // urządzenie z nazwą pod tym IP: usuń zdublowany wpis bez nazwy i zaznacz właściwe
      hosts.erase(std::remove_if(hosts.begin(), hosts.end(), [&](const Host& x) {
        return x.shared && x.ip == ip && !x.name.length();
      }), hosts.end());
      for (auto& x : hosts)
        if (!x.shared && x.name.length() && x.ip == ip && !isProxy(x.mac)) { h = &x; break; }
    }
  }
  if (!h)
    for (auto& x : hosts)
      if (!memcmp(x.mac, mac, 6) && ((!x.shared && !px) || x.ip == ip)) { h = &x; break; }

  bool shared = px && !proxied;          // MAC wzmacniacza bez urządzenia z nazwą pod tym IP: wpis po IP
  if (h && !px && !h->shared && h->seenSweep == sweepId && h->ip != ip) {
    // ten sam MAC drugi raz w tym skanie, pod innym IP → MAC współdzielony
    addProxy(mac);
    h->shared = true;
    loadSettings(*h);
    h = nullptr;
    shared = true;
  }

  if (!h) {
    if (hosts.size() >= MAX_HOSTS) {            // brak miejsca: usuń najdawniej widziane bez nazwy
      auto victim = hosts.end();
      for (auto it = hosts.begin(); it != hosts.end(); ++it)
        if (!it->online && !it->name.length() && (victim == hosts.end() || it->lastSeenMs < victim->lastSeenMs)) victim = it;
      if (victim == hosts.end()) return;
      hosts.erase(victim);
    }
    Host n;
    memcpy(n.mac, mac, 6);
    n.ip = ip;
    n.shared = shared;
    n.firstSeenMs = millis();
    n.sinceMs = millis();
    loadSettings(n);
    if (!n.name.length() && ip == WiFi.gatewayIP()) n.name = "Router";
    if (!shared && !wasSeen(mac) && !silentBaseline)
      logEvent("Nowe urządzenie w sieci: " + macStr(mac) + " (" + ip.toString() + ")");
    if (!shared) rememberSeen(mac);
    hosts.push_back(n);
    h = &hosts.back();
    h->online = true;
  }

  h->ip = ip;
  h->unseen = false;
  h->proxied = proxied;
  if (h->name.length() && !h->shared && (uint32_t)ip != h->savedIp) {   // zapis tylko przy zmianie IP
    h->savedIp = (uint32_t)ip;
    prefs.putUInt(("i" + hostId(*h)).c_str(), h->savedIp);
  }
  h->lastSeenMs = millis();
  h->seenSweep = sweepId;
  h->missed = 0;
  if (!h->online) {
    if (h->alerts && h->alertedDown)
      logEvent(hostLabel(*h) + ": znowu działa (przerwa " + dur((millis() - h->sinceMs) / 1000) + ", " +
               hhmmAtMs(h->sinceMs) + "-" + nowHHMM() + ")");
    h->online = true;
    h->alertedDown = false;
    h->sinceMs = millis();
  }
}

void markOffline(Host& h) {
  h.online = false;
  h.portUp = -1;
  h.sinceMs = h.lastSeenMs;
  if (h.alerts) { logEvent(hostLabel(h) + ": nie odpowiada (od " + hhmmAtMs(h.lastSeenMs) + ")"); h.alertedDown = true; }
}

void finishSweep() {
  lastSweepEndMs = millis();
  Serial.printf("[SCAN] koniec skanu %u: %u urządzeń, router %s\n", sweepId, hosts.size(), sweepSawRouter ? "OK" : "BRAK");

  if (gwBadSweep) { if (gwScore < 10) gwScore++; }
  else if (gwGoodSweep && gwScore) gwScore--;
  if (!gwAlarm && gwScore >= 2) {
    gwAlarm = true;
    logEvent("UWAGA: pod adresem routera " + WiFi.gatewayIP().toString() + " odpowiada inne urządzenie (MAC " +
             macStr(gwBadMac) + " zamiast " + macStr(gwMac) + "). Możliwe podszywanie się (ARP spoofing) albo wymiana routera");
  }
  if (gwAlarm && gwScore == 0) { gwAlarm = false; logEvent("Adres MAC routera znowu prawidłowy"); }
  gwBadSweep = gwGoodSweep = false;
  if (!sweepSawRouter) return;       // skan nieudany (np. problem z Wi-Fi): nie oznaczaj nikogo jako offline

  for (auto& h : hosts) {
    if (h.seenSweep == sweepId) continue;
    if (h.missed < 255) h.missed++;
    if (h.online && h.missed >= MISSED_OFFLINE) markOffline(h);
  }
  // zapomnij dawno niewidziane urządzenia bez nazwy
  hosts.erase(std::remove_if(hosts.begin(), hosts.end(), [](const Host& h) {
    return !h.online && !h.name.length() && (millis() - h.lastSeenMs) / 1000 > FORGET_AFTER_S;
  }), hosts.end());

  if (seenDirty) { prefs.putBytes("seen", seenMacs.data(), seenMacs.size() * 6); seenDirty = false; }
  firstSweepDone = true;
  silentBaseline = false;
}

void scanTick() {
  struct netif* nif = staNetif();
  if (!nif) return;

  if (!scanNext && !batchPending) {
    if (firstSweepDone && millis() - sweepStartMs < SCAN_INTERVAL_MS) return;
    sweepId++;
    sweepStartMs = millis();
    sweepSawRouter = false;
    scanNext = 1;
  }

  uint32_t base = (uint32_t)WiFi.localIP() & 0x00FFFFFF;   // /24 (kolejność sieciowa: ostatni oktet w najwyższym bajcie)
  uint32_t self = (uint32_t)WiFi.localIP();

  if (!batchPending) {
    arp.nif = nif;
    arp.n = 0;
    while (scanNext <= 254 && arp.n < 6) {
      uint32_t ip = base | ((uint32_t)scanNext << 24);
      scanNext++;
      if (ip != self) arp.ip[arp.n++] = ip;
    }
    if (arp.n) esp_netif_tcpip_exec(arpSendCb, &arp);
    batchPending = true;
    batchMs = millis();
    return;
  }

  if (millis() - batchMs < 500) return;
  esp_netif_tcpip_exec(arpReadCb, &arp);
  batchPending = false;
  for (int i = 0; i < arp.n; i++)
    if (arp.ok[i]) onSeen(IPAddress(arp.ip[i]), arp.mac[i]);
  if (scanNext > 254) { scanNext = 0; finishSweep(); }
}

// Pojedyncze sprawdzenie ARP (np. czy budzony PC już wstał). Blokuje ~0,5 s.
bool arpProbe(IPAddress ip, uint8_t* macOut = nullptr) {
  struct netif* nif = staNetif();
  if (!nif || batchPending) return false;
  ArpCtx c;
  c.nif = nif;
  c.n = 1;
  c.ip[0] = (uint32_t)ip;
  esp_netif_tcpip_exec(arpSendCb, &c);
  delay(500);
  esp_netif_tcpip_exec(arpReadCb, &c);
  if (c.ok[0] && macOut) memcpy(macOut, c.mac[0], 6);
  return c.ok[0];
}

// Szybkie sprawdzanie urządzeń z nazwą (co FAST_CHECK_MS, po jednym na obieg pętli),
// żeby wyłączenie np. PC było widać po ~1 min, a nie dopiero po kilku pełnych skanach.
int      fastNext      = -1;
uint32_t lastFastRound = 0;

void fastTick() {
  if (batchPending || wakeId.length() || !firstSweepDone) return;
  if (fastNext < 0) {
    if (millis() - lastFastRound < FAST_CHECK_MS) return;
    lastFastRound = millis();
    fastNext = 0;
  }
  while (fastNext < (int)hosts.size() && (!hosts[fastNext].name.length() || hosts[fastNext].ip == IPAddress())) fastNext++;
  if (fastNext >= (int)hosts.size()) { fastNext = -1; return; }

  Host& h = hosts[fastNext++];
  uint8_t mac[6];
  if (arpProbe(h.ip, mac) && (!memcmp(mac, h.mac, 6) || isProxy(mac))) {
    String id = hostId(h);
    onSeen(h.ip, mac);                    // może usunąć zdublowane wpisy, więc h szukamy od nowa
    Host* p = findHost(id);
    if (p && p->port) { int rtt; p->portUp = tcpOpen(p->ip, p->port, 800, rtt) ? 1 : 0; }
  } else {
    if (h.missed < 255) h.missed++;
    if (h.online && h.missed >= MISSED_OFFLINE) markOffline(h);
  }
}

// ============================ Infrastruktura ============================


enum { C_ROUTER, C_INET, C_PIHOLE, C_COUNT };
Check infra[C_COUNT] = {
  {"Router",      IPAddress(), PROBE_PING_OR_TCP, ROUTER_TCP_PORT, -1},
  {"Internet",    INET_IP,     PROBE_PING,        0,               C_ROUTER},
  {"Pi-hole DNS", PI_IP,       PROBE_DNS,         0,               -2},
};

bool tcpOpen(IPAddress ip, uint16_t port, int timeoutMs, int& rtt) {
  WiFiClient c;
  uint32_t t0 = millis();
  bool ok = c.connect(ip, port, timeoutMs);
  if (ok) rtt = millis() - t0;
  c.stop();
  return ok;
}

bool pingHost(IPAddress ip, int& rtt) {
  if (!Ping.ping(ip, 1)) return false;
  rtt = (int)Ping.averageTime();
  return true;
}

// Minimalne zapytanie DNS (typ A) prosto do Pi-hole.
bool dnsProbe(IPAddress server, const char* host, int& rtt) {
  uint8_t q[96];
  size_t n = 0;
  uint16_t id = esp_random() & 0xFFFF;
  q[n++] = id >> 8; q[n++] = id & 0xFF;
  q[n++] = 0x01;    q[n++] = 0x00;                 // RD = 1
  q[n++] = 0;       q[n++] = 1;                    // QDCOUNT = 1
  for (int i = 0; i < 6; i++) q[n++] = 0;
  for (const char* p = host; *p;) {
    const char* dot = strchr(p, '.');
    size_t len = dot ? (size_t)(dot - p) : strlen(p);
    if (len == 0 || len > 63 || n + len + 6 > sizeof q) return false;
    q[n++] = (uint8_t)len;
    memcpy(q + n, p, len);
    n += len;
    p += len;
    if (*p == '.') p++;
  }
  q[n++] = 0;
  q[n++] = 0; q[n++] = 1;                          // A
  q[n++] = 0; q[n++] = 1;                          // IN

  WiFiUDP udp;
  if (!udp.begin(49152 + (esp_random() % 16000))) return false;
  uint32_t t0 = millis();
  udp.beginPacket(server, 53);
  udp.write(q, n);
  if (!udp.endPacket()) { udp.stop(); return false; }

  bool ok = false;
  while (millis() - t0 < 1500) {
    if (udp.parsePacket() >= 12) {
      uint8_t r[12];
      udp.read(r, sizeof r);
      if (((r[0] << 8) | r[1]) == id && (r[2] & 0x80)) {
        ok = (r[3] & 0x0F) == 0 && ((r[6] << 8) | r[7]) > 0;
        if (ok) rtt = millis() - t0;
        break;
      }
    }
    delay(10);
  }
  udp.stop();
  return ok;
}

bool runProbe(Check& c) {
  int rtt = -1;
  bool ok = false;
  if (c.ip == IPAddress(0, 0, 0, 0)) return false;
  switch (c.probe) {
    case PROBE_PING:        ok = pingHost(c.ip, rtt); break;
    case PROBE_PING_OR_TCP: ok = pingHost(c.ip, rtt) || tcpOpen(c.ip, c.tcpPort, 800, rtt); break;
    case PROBE_DNS:         ok = dnsProbe(c.ip, DNS_TEST_HOST, rtt); break;
  }
  c.rttMs = ok ? rtt : -1;
  c.checked = true;
  Serial.printf("[CHK] %-12s %-15s %s %d ms\n", c.name, c.ip.toString().c_str(), ok ? "OK  " : "FAIL", rtt);
  return ok;
}

bool parentDown(const Check& c) {
  if (c.parent == -2) return piOffline();
  return c.parent >= 0 && !infra[c.parent].up;
}

void updateInfra(int i, bool ok) {
  Check& c = infra[i];
  if (ok) {
    c.fails = 0;
    if (!c.up) {
      if (c.alertedDown) {
        uint32_t secs = (millis() - c.sinceMs) / 1000;
        logEvent(String(c.name) + ": znowu działa (przerwa " + dur(secs) + ", " +
                 hhmmAtMs(c.sinceMs) + "-" + nowHHMM() + ")");
        addOutage(i, secs);
      }
      c.up = true;
      c.alertedDown = false;
      c.sinceMs = millis();
    }
    return;
  }
  if (c.fails == 0) c.firstFailMs = millis();
  if (c.fails < 255) c.fails++;
  if (c.up && c.fails >= FAILS_TO_ALERT) { c.up = false; c.sinceMs = c.firstFailMs; }
  if (!c.up && !c.alertedDown && !parentDown(c)) {
    logEvent(String(c.name) + ": nie odpowiada (od " + hhmmAtMs(c.sinceMs) + ")");
    c.alertedDown = true;
  }
}

int      nextInfra    = C_COUNT;
uint32_t lastInfraMs  = 0;

void infraTick() {
  if (nextInfra >= C_COUNT) {
    if (millis() - lastInfraMs < CHECK_INTERVAL_MS) return;
    lastInfraMs = millis();
    nextInfra = 0;
    infra[C_ROUTER].ip = WiFi.gatewayIP();
    infra[C_PIHOLE].ip = piIp();
  }
  bool ok = runProbe(infra[nextInfra]);
  if (nextInfra == C_INET) histAdd(ok, infra[C_INET].rttMs);
  updateInfra(nextInfra, ok);
  nextInfra++;
}

// ============================ Historia: przerwy i opóźnienie ============================

#define OUT_WIFI 9                       // "przerwa" = ESP32 bez Wi-Fi
std::vector<Outage> outages;             // najstarsze pierwsze

const char* outageName(uint8_t c) { return c < C_COUNT ? infra[c].name : "Wi-Fi (ESP32)"; }

void loadOutages() {
  size_t n = prefs.getBytesLength("outages") / sizeof(Outage);
  outages.resize(n);
  if (n) prefs.getBytes("outages", outages.data(), n * sizeof(Outage));
}

void addOutage(uint8_t check, uint32_t secs) {   // zapis do pamięci tylko przy końcu przerwy (rzadko)
  Outage o = {};
  o.start = timeValid() ? (uint32_t)(time(nullptr) - secs) : 0;
  o.secs  = secs;
  o.check = check;
  if (outages.size() >= MAX_OUTAGES) outages.erase(outages.begin());
  outages.push_back(o);
  prefs.putBytes("outages", outages.data(), outages.size() * sizeof(Outage));
}

RttBucket hist[HIST_SLOTS];
int64_t   histSlot = 0;                  // numer bieżącego przedziału od startu ESP32

uint32_t upS() { return (uint32_t)(esp_timer_get_time() / 1000000LL); }   // bez przepełnienia po 49 dniach

void histRoll() {
  int64_t slot = upS() / HIST_STEP_S;
  while (histSlot < slot) { histSlot++; hist[histSlot % HIST_SLOTS] = RttBucket{}; }
}

void histAdd(bool ok, int rtt) {
  histRoll();
  RttBucket& b = hist[histSlot % HIST_SLOTS];
  if (ok && rtt >= 0) {
    b.sum += rtt;
    if (rtt > b.max) b.max = rtt;
    if (b.ok < 255) b.ok++;
  } else if (b.fail < 255) {
    b.fail++;
  }
}

void updateLed() {
  bool problem = false;
  for (auto& c : infra) if (!c.up) problem = true;
  if (gwAlarm) problem = true;
  for (auto& h : hosts) if (h.alerts && !h.online) problem = true;
  led(problem);
}

// ============================ Wake-on-LAN ============================

WiFiUDP   wolUdp;
WakeOnLan WOL(wolUdp);
uint32_t  wakeSentMs = 0, lastWakeProbe = 0;

bool doWake(Host* h, const String& source) {
  if (!h) return false;
  WOL.calculateBroadcastAddress(WiFi.localIP(), WiFi.subnetMask());
  bool sent = WOL.sendMagicPacket(macStr(h->mac));
  for (int k = 0; k < 3; k++) { led(true); delay(80); led(false); delay(80); }
  if (!sent) { logEvent("Nie udało się wysłać magic packetu do " + hostLabel(*h)); return false; }
  logEvent("Wysłano magic packet do " + hostLabel(*h) + " (" + source + ")");
  wakeId = hostId(*h);
  wakeNetUp = false;
  wakeSentMs = lastWakeProbe = millis();
  return true;
}

void watchWake() {
  if (!wakeId.length() || millis() - lastWakeProbe < WAKE_PROBE_MS || batchPending) return;
  lastWakeProbe = millis();
  Host* h = findHost(wakeId);
  if (!h) { wakeId = ""; return; }

  String after = dur((millis() - wakeSentMs) / 1000);
  // etap 1: urządzenie odpowiada w sieci
  if (!wakeNetUp) {
    uint8_t mac[6];
    bool up = (int32_t)(h->lastSeenMs - wakeSentMs) > 0;      // znaleziony przez skan (np. pod nowym IP)
    if (!up && h->ip != IPAddress() && arpProbe(h->ip, mac) && (!memcmp(mac, h->mac, 6) || isProxy(mac))) {
      onSeen(h->ip, mac);
      up = true;
      h = findHost(wakeId);
      if (!h) { wakeId = ""; return; }
    }
    if (up) {
      wakeNetUp = true;
      logEvent(hostLabel(*h) + " działa w sieci (po " + after + ")");
      if (!h->port) { wakeId = ""; return; }
    }
  }
  // etap 2: usługa gotowa (np. Windows uruchomiony i przyjmuje pulpit zdalny)
  if (wakeNetUp && h->port) {
    int rtt;
    if (tcpOpen(h->ip, h->port, 800, rtt)) {
      h->portUp = 1;
      logEvent(hostLabel(*h) + ": " + portLabel(h->port) + " gotowy (po " + after + ")");
      wakeId = "";
      return;
    }
    h->portUp = 0;
  }
  if (millis() - wakeSentMs >= WAKE_WATCH_MS) {
    if (wakeNetUp)
      logEvent(hostLabel(*h) + " działa, ale " + portLabel(h->port) + " nie odpowiada po " + after +
               " (Windows jeszcze się uruchamia? zapora?)");
    else
      logEvent(hostLabel(*h) + " nie wstał w ciągu " + after +
               " (sprawdź: BIOS ErP/Wake on LAN, kabel sieciowy, zasilanie)");
    wakeId = "";
  }
}

Host* firstWakeable() {
  for (auto& h : hosts) if (h.wake) return &h;
  return nullptr;
}

void handleButton() {
  static uint32_t pressStart = 0;
  static bool fired = false;
  if (digitalRead(WAKE_BUTTON_PIN) == LOW) {
    if (!pressStart) pressStart = millis();
    if (!fired && millis() - pressStart > 1000) { fired = true; doWake(firstWakeable(), "przycisk"); }
  } else {
    pressStart = 0;
    fired = false;
  }
}

// ============================ Strona WWW ============================

WebServer web(80);

bool webAuth() {
  if (strlen(WEB_PASS) == 0) return true;
  if (web.authenticate(WEB_USER, WEB_PASS)) return true;
  web.requestAuthentication(BASIC_AUTH, "esp32-netmon");
  return false;
}

// POST tylko z naszej strony: obca strona nie wyśle własnego nagłówka bez zgody (CORS).
bool postAllowed() {
  if (!webAuth()) return false;
  if (web.header("X-Netmon") == "1") return true;
  web.send(400, "application/json", "{\"ok\":false}");
  return false;
}

void sendOk(bool ok) { web.send(ok ? 200 : 400, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}"); }

void handleRoot() {
  if (!webAuth()) return;
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "text/html; charset=utf-8", INDEX_HTML);
}

void handleStatus() {
  if (!webAuth()) return;
  JsonDocument d;
  bool tv = timeValid();
  time_t now = time(nullptr);
  d["now"]    = tv ? (long)now : 0;
  d["uptime"] = millis() / 1000;
  d["ip"]     = WiFi.localIP().toString();
  d["rssi"]   = WiFi.RSSI();
  d["ap"]     = WiFi.BSSIDstr();
  d["pihole"] = PIHOLE_URL;

  JsonObject s = d["scan"].to<JsonObject>();
  s["running"]  = scanNext > 0;
  s["progress"] = scanNext > 0 ? scanNext * 100 / 254 : 100;
  s["ago"]      = lastSweepEndMs ? (millis() - lastSweepEndMs) / 1000 : -1;
  s["every"]    = SCAN_INTERVAL_MS / 1000;

  JsonArray inf = d["infra"].to<JsonArray>();
  for (auto& c : infra) {
    JsonObject o = inf.add<JsonObject>();
    o["name"]    = c.name;
    o["ip"]      = c.ip.toString();
    o["checked"] = c.checked;
    o["up"]      = c.up;
    o["rtt"]     = c.rttMs;
    o["since"]   = c.sinceMs ? (millis() - c.sinceMs) / 1000 : millis() / 1000;
  }

  JsonArray arr = d["hosts"].to<JsonArray>();
  for (auto& h : hosts) {
    JsonObject o = arr.add<JsonObject>();
    o["id"]     = hostId(h);
    o["name"]   = h.name;
    o["ip"]     = h.ip == IPAddress() ? String("") : h.ip.toString();
    o["unseen"] = h.unseen;
    o["mac"]    = macStr(h.mac);
    o["rnd"]    = (h.mac[0] & 0x02) != 0;     // MAC losowy/prywatny (zwykle telefon)
    o["shared"] = h.shared || h.proxied;
    o["online"] = h.online;
    o["since"]  = (millis() - h.sinceMs) / 1000;
    o["seen"]   = (millis() - h.lastSeenMs) / 1000;
    o["wake"]   = h.wake;
    o["alerts"] = h.alerts;
    o["port"]   = h.port;
    if (h.port) { o["portName"] = portLabel(h.port); o["portUp"] = h.portUp; }
  }

  if (piStatusMs) {
    d["pi"]    = serialized(piStatus);
    d["piAge"] = (millis() - piStatusMs) / 1000;
  }
  d["piStale"] = PI_STALE_S;

  JsonObject g = d["gw"].to<JsonObject>();
  if (gwKnown) g["mac"] = macStr(gwMac);
  g["alarm"] = gwAlarm;
  if (gwAlarm) g["bad"] = macStr(gwBadMac);

  JsonObject w = d["wake"].to<JsonObject>();
  w["net"]     = wakeNetUp;
  w["id"]      = wakeId;
  w["elapsed"] = wakeId.length() ? (millis() - wakeSentMs) / 1000 : 0;

  JsonArray ev = d["events"].to<JsonArray>();
  for (auto it = events.rbegin(); it != events.rend(); ++it) {
    uint32_t ago = (millis() - it->ms) / 1000;
    JsonObject e = ev.add<JsonObject>();
    e["t"]   = it->t ? (long)it->t : (tv ? (long)(now - ago) : 0);
    e["ago"] = ago;
    e["msg"] = it->msg;
  }

  String out;
  serializeJson(d, out);
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", out);
}

// Wykres opóźnienia (24 h, od najstarszego) + lista przerw (od najnowszej)
void handleHistory() {
  if (!webAuth()) return;
  histRoll();
  String o;
  o.reserve(HIST_SLOTS * 14 + MAX_OUTAGES * 50 + 100);
  o += "{\"step\":";
  o += String(HIST_STEP_S);
  o += ",\"rtt\":[";
  for (int k = 0; k < HIST_SLOTS; k++) {
    int64_t s = histSlot - (HIST_SLOTS - 1) + k;
    if (k) o += ',';
    const RttBucket* b = s >= 0 ? &hist[s % HIST_SLOTS] : nullptr;
    if (!b || (!b->ok && !b->fail)) { o += "null"; continue; }
    o += '[';
    o += b->ok ? String((unsigned)(b->sum / b->ok)) : String("null");
    o += ',' + String((unsigned)b->max) + ',' + String((unsigned)b->ok) + ',' + String((unsigned)b->fail) + ']';
  }
  o += "],\"outages\":[";
  for (int i = (int)outages.size() - 1; i >= 0; i--) {
    const Outage& x = outages[i];
    if (i != (int)outages.size() - 1) o += ',';
    o += "{\"n\":\"" + String(outageName(x.check)) + "\",\"s\":" + String(x.start) + ",\"d\":" + String(x.secs) + "}";
  }
  o += "]}";
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", o);
}

// Stan Raspberry Pi: Pi wysyła co minutę {"rows":[["etykieta","wartość",problem],...]}.
// Przyjmowane tylko od adresu Pi.

void handlePi() {
  if (!postAllowed()) return;
  if (!isPiAddr(web.client().remoteIP())) { web.send(403, "application/json", "{\"ok\":false}"); return; }
  String body = web.arg("plain");
  JsonDocument d;
  if (body.length() > 8000 || deserializeJson(d, body) || !d["rows"].is<JsonArray>()) { sendOk(false); return; }
  if (d["event"].is<const char*>()) {      // Pi może zgłosić zdarzenie (np. zmiana publicznego IP)
    String ev = d["event"].as<String>();
    if (ev.length() > 200) ev = ev.substring(0, 200);
    logEvent("Pi: " + ev);
    d.remove("event");
  }
  piStatus = "";
  serializeJson(d, piStatus);
  piStatusMs = millis();
  sendOk(true);
}

// Sieci Wi-Fi w okolicy (diagnostyka zasięgu i zakłóceń; ESP32 widzi tylko 2,4 GHz).
// Skan trwa ok. 2-3 s, wynik trzymany 15 s, żeby odświeżanie nie skanowało w kółko.
const char* encName(wifi_auth_mode_t e) {
  switch (e) {
    case WIFI_AUTH_OPEN:          return "otwarta";
    case WIFI_AUTH_WEP:           return "WEP";
    case WIFI_AUTH_WPA_PSK:       return "WPA";
    case WIFI_AUTH_WPA2_PSK:      return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:  return "WPA/WPA2";
    case WIFI_AUTH_WPA3_PSK:      return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
    default:                      return "inne";
  }
}

void handleWifiScan() {
  if (!webAuth()) return;
  static String cache;
  static uint32_t cacheMs = 0;
  if (!cache.length() || millis() - cacheMs > 15000) {
    int n = WiFi.scanNetworks(false, true, false, 150);
    JsonDocument d;
    d["bssid"] = WiFi.BSSIDstr();
    d["ch"]    = WiFi.channel();
    JsonArray a = d["nets"].to<JsonArray>();
    for (int i = 0; i < n; i++) {
      JsonObject o = a.add<JsonObject>();
      o["ssid"]  = WiFi.SSID(i);
      o["bssid"] = WiFi.BSSIDstr(i);
      o["rssi"]  = WiFi.RSSI(i);
      o["ch"]    = WiFi.channel(i);
      o["enc"]   = encName(WiFi.encryptionType(i));
    }
    WiFi.scanDelete();
    cache = "";
    serializeJson(d, cache);
    cacheMs = millis();
  }
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", cache);
}

// "To nowy router": zapamiętaj obecny MAC jako właściwy
void handleGwAccept() {
  if (!postAllowed()) return;
  if (!gwAlarm) { sendOk(false); return; }
  memcpy(gwMac, gwBadMac, 6);
  prefs.putBytes("gwmac", gwMac, 6);
  gwAlarm = false;
  gwScore = 0;
  logEvent("Zaakceptowano nowy adres MAC routera: " + macStr(gwMac));
  sendOk(true);
}

void handleWake() {
  if (!postAllowed()) return;
  sendOk(doWake(findHost(web.arg("id")), "strona WWW"));
}

void handleHost() {
  if (!postAllowed()) return;
  Host* h = findHost(web.arg("id"));
  if (!h) { sendOk(false); return; }
  String name = web.arg("name");
  name.trim();
  if (name.length() > 32) name = name.substring(0, 32);
  h->name   = name;
  h->wake   = web.arg("wake") == "1";
  h->alerts = web.arg("alerts") == "1";
  long port = web.arg("port").toInt();
  h->port   = (port > 0 && port < 65536) ? (uint16_t)port : 0;
  h->portUp = -1;
  if (h->online) h->alertedDown = false;
  saveSettings(*h);
  logEvent("Zmieniono ustawienia: " + hostLabel(*h));
  sendOk(true);
}

void handleForget() {
  if (!postAllowed()) return;
  String id = web.arg("id");
  auto it = std::find_if(hosts.begin(), hosts.end(), [&](const Host& h) { return hostId(h) == id; });
  if (it == hosts.end()) { sendOk(false); return; }
  prefs.remove(id.c_str());
  prefs.remove(("p" + id).c_str());
  prefs.remove(("i" + id).c_str());
  hosts.erase(it);
  sendOk(true);
}

void startWeb() {
  const char* hdrs[] = {"X-Netmon"};
  web.collectHeaders(hdrs, 1);
  web.on("/", HTTP_GET, handleRoot);
  web.on("/netmon/status", HTTP_GET, handleStatus);
  web.on("/netmon/wake", HTTP_POST, handleWake);
  web.on("/netmon/host", HTTP_POST, handleHost);
  web.on("/netmon/forget", HTTP_POST, handleForget);
  web.on("/netmon/history", HTTP_GET, handleHistory);
  web.on("/netmon/pi", HTTP_POST, handlePi);
  web.on("/netmon/gwaccept", HTTP_POST, handleGwAccept);
  web.on("/netmon/wifiscan", HTTP_GET, handleWifiScan);
  web.onNotFound([] { web.send(404, "text/plain", "404"); });
  web.begin();
  Serial.printf("[WEB] http://%s/\n", WiFi.localIP().toString().c_str());
}

// ============================ Wi-Fi ============================

#define IP4ADDR(...) ESP_IP4TOADDR(__VA_ARGS__)   // rozwija "1, 1, 1, 1" z config.h na 4 argumenty

void applyDns() {   // DHCP przy odnowieniu dzierżawy mógłby nadpisać DNS
  esp_netif_t* nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if (!nif) return;
  esp_netif_dns_info_t d = {};
  d.ip.type = ESP_IPADDR_TYPE_V4;
  d.ip.u_addr.ip4.addr = IP4ADDR(ESP_DNS1);
  esp_netif_set_dns_info(nif, ESP_NETIF_DNS_MAIN, &d);
  d.ip.u_addr.ip4.addr = IP4ADDR(ESP_DNS2);
  esp_netif_set_dns_info(nif, ESP_NETIF_DNS_BACKUP, &d);
}

const char* resetReason() {
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON:   return "włączenie zasilania lub przycisk EN";
    case ESP_RST_EXT:       return "przycisk reset";
    case ESP_RST_SW:        return "restart programowy";
    case ESP_RST_PANIC:     return "błąd programu";
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
    case ESP_RST_WDT:       return "watchdog";
    case ESP_RST_BROWNOUT:  return "spadek napięcia zasilania";
    default:                return "inny";
  }
}

uint32_t wifiDownMs = 0;
uint32_t lastRoamMs = 0;
uint8_t  curAp[6] = {0};
bool     apPinned = false;   // WiFi.begin z konkretnym BSSID
uint8_t  prefAp[6];
bool     hasPrefAp = false;  // WIFI_BSSID z config.h: punkt dostępu, którego ESP32 ma się trzymać

void connectWifi() {
  WiFi.mode(WIFI_STA);
  WiFi.setHostname(HOSTNAME);
  WiFi.setAutoReconnect(true);
  // Router i wzmacniacze mają tę samą nazwę sieci. ESP32 stoi przy routerze, więc łączy się
  // właśnie z nim (WIFI_BSSID); gdy go nie znajdzie, z najsilniejszym punktem tej sieci.
  WiFi.setScanMethod(WIFI_ALL_CHANNEL_SCAN);
  WiFi.setSortMethod(WIFI_CONNECT_AP_BY_SIGNAL);
  WiFi.setSleep(false);
  hasPrefAp = parseMac(WIFI_BSSID, prefAp);
  apPinned = hasPrefAp;
  if (hasPrefAp) WiFi.begin(WIFI_SSID, WIFI_PASS, 0, prefAp);
  else WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.printf("[WIFI] łączenie z %s%s", WIFI_SSID, hasPrefAp ? " (router)" : "");
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED) {
    led(((millis() / 250) % 2) == 0);
    delay(250);
    Serial.print('.');
    if (apPinned && millis() - t0 > 30000) {          // routera nie widać: dowolny punkt tej sieci
      Serial.print("\n[WIFI] brak routera, łączę z najsilniejszym punktem");
      apPinned = false;
      WiFi.disconnect();
      WiFi.begin(WIFI_SSID, WIFI_PASS);
    }
    if (millis() - t0 > 90000) { Serial.println("\n[WIFI] brak połączenia, restart"); ESP.restart(); }
  }
  led(false);
  Serial.printf("\n[WIFI] OK, IP %s, brama %s, RSSI %d dBm\n", WiFi.localIP().toString().c_str(),
                WiFi.gatewayIP().toString().c_str(), WiFi.RSSI());
  applyDns();
}

// Nazwa punktu dostępu: urządzenie z listy o tym samym MAC (np. "Wzmacniacz"), inaczej sam BSSID.
String apName(const uint8_t* b) {
  for (auto& h : hosts) if (h.name.length() && !memcmp(h.mac, b, 6)) return h.name + " (" + macStr(b) + ")";
  return macStr(b);
}

// Zmiana punktu dostępu = zdarzenie. Ważne, bo przy wzmacniaczu z tą samą nazwą sieci urządzenia
// "po drugiej stronie" widać pod innym MAC-iem i wyglądają na offline.
void apTick() {
  const uint8_t* b = WiFi.BSSID();
  if (!b || !memcmp(b, curAp, 6)) return;
  bool first = !curAp[0] && !curAp[1] && !curAp[2];
  memcpy(curAp, b, 6);
  logEvent(String(first ? "Wi-Fi: połączono przez " : "Wi-Fi: zmiana punktu dostępu na ") + apName(b) +
           ", " + String(WiFi.RSSI()) + " dBm");
}

// Po zaniku punktu dostępu ESP32 łączy się z czymkolwiek i zostaje tam, nawet przy -90 dBm.
// Gdy sygnał jest słaby, co ROAM_CHECK_MS szukaj tej samej sieci z wyraźnie lepszym sygnałem.
void roamTick() {
  if (millis() - lastRoamMs < ROAM_CHECK_MS) return;
  lastRoamMs = millis();
  int cur = WiFi.RSSI();
  bool onPref = hasPrefAp && !memcmp(WiFi.BSSID(), prefAp, 6);
  if (onPref) return;                                   // jesteśmy na routerze
  if (!hasPrefAp && cur > ROAM_RSSI) return;            // bez ustawionego routera: tylko przy słabym sygnale
  int n = WiFi.scanNetworks(false, false, false, 120, 0, WIFI_SSID);   // ok. 1,5 s
  int best = -1;
  for (int i = 0; i < n; i++) {
    if (WiFi.SSID(i) != WIFI_SSID) continue;
    if (hasPrefAp && !memcmp(WiFi.BSSID(i), prefAp, 6)) {   // router znowu widoczny: wracamy do niego
      int ch = WiFi.channel(i), r = WiFi.RSSI(i);
      WiFi.scanDelete();
      logEvent("Wi-Fi: wracam do routera " + macStr(prefAp) + " (" + String(r) + " dBm, było " + String(cur) + " dBm)");
      WiFi.begin(WIFI_SSID, WIFI_PASS, ch, prefAp);
      apPinned = true;
      return;
    }
    if (best < 0 || WiFi.RSSI(i) > WiFi.RSSI(best)) best = i;
  }
  if (cur > ROAM_RSSI) { WiFi.scanDelete(); return; }
  if (best >= 0 && WiFi.RSSI(best) >= cur + ROAM_MARGIN && memcmp(WiFi.BSSID(best), WiFi.BSSID(), 6)) {
    uint8_t b[6]; memcpy(b, WiFi.BSSID(best), 6);
    int ch = WiFi.channel(best), r = WiFi.RSSI(best);
    WiFi.scanDelete();
    logEvent("Wi-Fi: słaby sygnał (" + String(cur) + " dBm), przełączam na " + apName(b) + " (" + String(r) + " dBm)");
    WiFi.begin(WIFI_SSID, WIFI_PASS, ch, b);
    apPinned = true;
    return;
  }
  WiFi.scanDelete();
}

bool wifiOk() {
  if (WiFi.status() == WL_CONNECTED) {
    if (wifiDownMs) {
      uint32_t s = (millis() - wifiDownMs) / 1000;
      if (s >= 60) { logEvent("ESP32 odzyskało Wi-Fi (brak przez " + dur(s) + ")"); addOutage(OUT_WIFI, s); }
      wifiDownMs = 0;
      applyDns();
    }
    return true;
  }
  if (!wifiDownMs) { wifiDownMs = millis(); Serial.println("[WIFI] utracono połączenie"); }
  // przypięty punkt dostępu zniknął: wróć do łączenia z najsilniejszym dowolnym
  if (apPinned && millis() - wifiDownMs > 20000) { apPinned = false; WiFi.begin(WIFI_SSID, WIFI_PASS); }
  if (millis() - wifiDownMs > WIFI_RESTART_MS) ESP.restart();
  led(((millis() / 500) % 2) == 0);
  delay(200);
  return false;
}

// Raspberry Pi pyta przez USB "ping" przed restartem ESP32: "pong" = ESP32 działa, zawiodła sieć.
void serialTick() {
  static String buf;
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      buf.trim();
      if (buf == "ping") Serial.println("pong");
      buf = "";
    } else if (buf.length() < 32) buf += c;
  }
}

// ============================ setup / loop ============================

uint32_t lastDnsFixMs = 0, lastLedMs = 0;

void setup() {
  Serial.begin(115200);
  delay(200);
  Serial.println("\n=== esp32-netmon ===");
  pinMode(LED_PIN, OUTPUT);
  pinMode(WAKE_BUTTON_PIN, INPUT_PULLUP);

  prefs.begin("netmon", false);
  loadSeen();
  loadOutages();
  loadProxies();
  gwKnown = prefs.getBytesLength("gwmac") == 6 && prefs.getBytes("gwmac", gwMac, 6) == 6;
  silentBaseline = seenMacs.empty();   // pierwsze uruchomienie w ogóle: nie zgłaszaj wszystkich jako nowe
  restoreHosts();

  connectWifi();
  lastRoamMs = millis() - ROAM_CHECK_MS + 30000;   // pierwsze sprawdzenie punktu dostępu już po 30 s
  configTzTime(TZ_INFO, "pool.ntp.org", "time.cloudflare.com");
  WOL.setRepeat(3, 100);
  infra[C_ROUTER].ip = WiFi.gatewayIP();
  for (auto& c : infra) c.sinceMs = millis();
  nextInfra = 0;                       // pierwsze sprawdzenie od razu
  lastInfraMs = millis();

  startWeb();
  logEvent("ESP32 uruchomiony (powód: " + String(resetReason()) + ")");
}

void loop() {
  serialTick();
  handleButton();
  if (!wifiOk()) return;
  if (millis() - lastDnsFixMs > 10000) { lastDnsFixMs = millis(); applyDns(); }

  web.handleClient();
  scanTick();
  web.handleClient();
  if (!batchPending) infraTick();      // ping nie w trakcie czekania na odpowiedzi ARP
  web.handleClient();
  watchWake();
  fastTick();
  apTick();
  if (!batchPending && !wakeId.length()) roamTick();
  handleButton();
  if (millis() - lastLedMs > 1000) { lastLedMs = millis(); updateLed(); }
  delay(5);
}
