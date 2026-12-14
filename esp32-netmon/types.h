#pragma once
// Struktury w osobnym pliku: Arduino dopisuje deklaracje funkcji na początku .ino,
// więc typy muszą być znane wcześniej.
#include <Arduino.h>
#include <IPAddress.h>
#include <time.h>

struct Event { time_t t; uint32_t ms; String msg; };

// Urządzenie wykryte w sieci
struct Host {
  uint8_t   mac[6];
  IPAddress ip;
  bool      shared = false;   // ten sam MAC pod kilkoma IP (np. za wzmacniaczem Wi-Fi): rozróżniamy po IP
  String    name;
  bool      wake = false, alerts = false, isPi = false;
  bool      online = false, alertedDown = false;
  uint8_t   missed = 0;
  uint32_t  seenSweep = 0;
  uint32_t  firstSeenMs = 0, lastSeenMs = 0, sinceMs = 0;
  uint16_t  port = 0;           // usługa do sprawdzania (np. 3389 = pulpit zdalny)
  int8_t    portUp = -1;        // -1 nie sprawdzano, 0 zamknięty, 1 otwarty
  bool      unseen = false;     // przywrócone z pamięci po starcie ESP32, jeszcze nie widziane w sieci
  uint32_t  savedIp = 0;        // ostatni IP zapisany w pamięci (klucz "i<id>")
  bool      proxied = false;    // ostatnio widziane przez wzmacniacz (pod jego zastępczym MAC-iem)
};

// Partia zapytań ARP (wykonywana w wątku TCP/IP)
struct ArpCtx {
  struct netif* nif;
  uint32_t ip[8];          // adresy w kolejności sieciowej
  uint8_t  n;
  bool     ok[8];
  uint8_t  mac[8][6];
};

// Sprawdzenie infrastruktury (router, internet, Pi-hole DNS)
enum Probe : uint8_t { PROBE_PING, PROBE_PING_OR_TCP, PROBE_DNS };

struct Check {
  const char* name;
  IPAddress   ip;
  Probe       probe;
  uint16_t    tcpPort;
  int8_t      parent;      // -1 brak; -2 = zależy od Raspberry Pi

  bool     up          = true;   // startujemy od "działa": awaria dopiero po FAILS_TO_ALERT próbach
  bool     alertedDown = false;
  uint8_t  fails       = 0;
  uint32_t firstFailMs = 0;
  uint32_t sinceMs     = 0;
  int      rttMs       = -1;
  bool     checked     = false;
};

// Zakończona przerwa (router / internet / Pi-hole DNS / Wi-Fi ESP32), zapisywana w pamięci ESP32
struct Outage {
  uint32_t start;    // czas uniksowy początku (0 = nieznany)
  uint32_t secs;     // długość
  uint8_t  check;    // indeks w infra[] albo OUT_WIFI
  uint8_t  pad[3];
};

// 5-minutowy przedział historii pingów do internetu
struct RttBucket {
  uint32_t sum;      // suma czasów udanych pingów
  uint16_t max;
  uint8_t  ok, fail;
};
