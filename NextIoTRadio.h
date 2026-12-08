#pragma once

// NextIoT Radio: sensors that talk ESP-NOW to a gateway radio instead of
// Wi-Fi + HTTPS to NextIoT. Protocol v1: frame layout, HKDF key derivation,
// AES-128-GCM, record bodies, send slots, the gateway's serial line framing
// and a self-test against the protocol's frozen test vectors.
//
// Opt-in and small: nothing here uses the NextIoT object, ArduinoJson,
// String or the heap, so a sketch that includes only NextIoTRadio.h links
// none of the HTTPS/MQTT client. AES-GCM and HKDF use the mbedtls already in
// the ESP32 core (hardware AES); on ESP8266 only the codec is available.
//
// The protocol is specified in the sensor-gateway project's docs/PROTOCOL.md;
// its Python reference (sgwproto.py) produces the same vectors as selfTest().
// All multi-byte integers on the radio are little-endian.

#include <stddef.h>
#include <stdint.h>

#if defined(ESP32) || defined(NEXTIOT_RADIO_MBEDTLS)
#define NEXTIOT_RADIO_HAS_CRYPTO 1
#else
#define NEXTIOT_RADIO_HAS_CRYPTO 0
#endif

namespace NextIoTRadio {

constexpr uint8_t kVersion = 1;
constexpr uint8_t kMagic = 0x53;  // 'S'

// Frame types
constexpr uint8_t DATA = 0x01;            // sensor -> gateway, unicast, K_up
constexpr uint8_t ALERT = 0x02;           // sensor -> gateway, unicast, K_up
constexpr uint8_t DISCOVER = 0x03;        // sensor -> all, broadcast, K_up
constexpr uint8_t DISCOVER_REPLY = 0x04;  // gateway -> sensor, broadcast, K_down
constexpr uint8_t ACK = 0x05;             // gateway -> sensor, broadcast, K_down

// Sizes
constexpr size_t kMaxFrame = 250;  // ESP-NOW v1 payload limit
constexpr size_t kHeaderLen = 24;
constexpr size_t kTagLen = 16;
constexpr size_t kMaxPlaintext = kMaxFrame - kHeaderLen - kTagLen;  // 210
constexpr size_t kStatusLen = 15;
constexpr size_t kRecordLen = 14;
constexpr size_t kDownLen = 25;
constexpr uint8_t kMaxRecords = (kMaxPlaintext - kStatusLen) / kRecordLen;  // 13
constexpr size_t kKeyLen = 16;
constexpr size_t kLineMax = 1024;

// Header flags
constexpr uint8_t HF_RETRY = 0x01;
// Status flags
constexpr uint8_t SF_TIME_SYNCED = 0x01;
constexpr uint8_t SF_IDENTIFY = 0x02;
constexpr uint8_t SF_SHT_FAULT = 0x04;
constexpr uint8_t SF_BUF_OVERFLOW = 0x08;
// Record flags and invalid values
constexpr uint8_t RF_SENSOR_ERROR = 0x01;
constexpr int16_t kTempInvalid = -32768;
constexpr uint16_t kRhInvalid = 0xFFFF;
// Alert states
constexpr uint8_t ST_NORMAL = 0, ST_PENDING = 1, ST_ALERT = 2, ST_RECOVERED = 3;
// Downlink
constexpr uint8_t TF_TIME_VALID = 0x01;
constexpr uint8_t CMD_IDENTIFY = 0x01;
// Config limits (a sensor keeps its old values when a new one is outside)
constexpr int16_t kTmaxMin = -4000, kTmaxMax = 12500;
constexpr uint16_t kIntervalMin = 10, kIntervalMax = 3600, kHoldMax = 3600;

// Results
enum Result : int {
  OK = 0,
  E_FOREIGN,   // not this protocol (length or magic): ignore silently
  E_VERSION,   // unsupported protocol version
  E_FORMAT,    // malformed header or body
  E_AUTH,      // GCM tag check failed
  E_INTERNAL,  // crypto library error or bad arguments
};
const char* why(int result);  // "ok", "foreign", "version", "format", "auth", "internal"

struct Header {
  uint8_t type, flags;
  uint8_t src[6], dst[6];
  uint32_t boot, seq;
};

struct Status {
  uint16_t fw, cfgVer;
  int16_t tMaxC100;
  uint16_t intervalS, holdS;
  int8_t ackRssi;
  uint8_t resetReason, pending, flags;
};

struct Record {
  uint32_t sampleSeq, ageS;
  int16_t tempC100;
  uint16_t rhC100;
  uint8_t state, rflags;
};

struct Down {
  uint32_t ackedBoot, ackedSeq, unixS;
  uint16_t unixMs;
  uint8_t timeFlags;
  int8_t rxRssi;
  uint16_t cfgVer;
  int16_t tMaxC100;
  uint16_t intervalS, holdS;
  uint8_t cmd;
};

extern const uint8_t kBroadcast[6];

// ---- header, keys, nonce
int parseHeader(const uint8_t* frame, size_t len, Header* h);
void packHeader(const Header& h, uint8_t out[kHeaderLen]);
bool isUplink(uint8_t type);
void nonce(const uint8_t src[6], uint32_t boot, uint32_t seq, uint8_t out[12]);

#if NEXTIOT_RADIO_HAS_CRYPTO
// K_up / K_down of one sensor: HKDF-SHA256(master, salt "sensor-gw/v1", "up"/"down" + MAC)
bool deriveKeys(const uint8_t master[kKeyLen], const uint8_t mac[6], uint8_t kUp[kKeyLen], uint8_t kDown[kKeyLen]);
bool hkdf16(const uint8_t* ikm, size_t ikmLen, const uint8_t* salt, size_t saltLen,
            const uint8_t* info, size_t infoLen, uint8_t out[16]);
// frame: kMaxFrame bytes; pt: kMaxPlaintext bytes
int sealFrame(const uint8_t key[kKeyLen], const Header& h, const uint8_t* pt, size_t ptLen,
              uint8_t* frame, size_t* frameLen);
int openFrame(const uint8_t key[kKeyLen], const uint8_t* frame, size_t len, Header* h,
              uint8_t* pt, size_t* ptLen);
#endif

// ---- bodies
size_t encodeUplink(const Status& s, const Record* recs, uint8_t n, uint8_t* out);  // 0 on error
int decodeUplink(const uint8_t* pt, size_t len, Status* s, Record* recs, uint8_t* n);  // recs may be null
size_t encodeDown(const Down& d, uint8_t out[kDownLen]);
int decodeDown(const uint8_t* pt, size_t len, Down* d);

// ---- rules and helpers
// Replay rule: accept only a strictly greater (boot, seq) pair.
bool isNewer(uint32_t boot, uint32_t seq, bool haveLast, uint32_t lastBoot, uint32_t lastSeq);
uint32_t fnv1a32(const uint8_t* data, size_t len);
uint32_t slotMs(const uint8_t mac[6], uint16_t intervalS);  // offset of the send slot in each interval
bool configValid(int16_t tMaxC100, uint16_t intervalS, uint16_t holdS);
void macToString(const uint8_t mac[6], char out[18]);  // "AA:BB:CC:DD:EE:FF"
bool parseMac(const char* text, uint8_t out[6]);
void hexEncode(const uint8_t* data, size_t len, char* out);  // lower case + NUL (2*len+1 bytes)
bool hexDecode(const char* hex, uint8_t* out, size_t outLen);  // exactly 2*outLen hex digits

// ---- gateway serial lines: <compact JSON>*<CRC-16/CCITT-FALSE, 4 hex>\n
uint16_t crc16(const uint8_t* data, size_t len);
// buf holds len bytes of JSON; appends "*XXXX\n" and a NUL. New length, or 0 if cap is too small.
size_t lineSeal(char* buf, size_t len, size_t cap);
// One received line, NUL-terminated, without '\n' (a trailing '\r' is removed).
// 1 = message (the '*' becomes NUL: line is now the bare JSON), 0 = log line, -1 = bad CRC/framing.
int lineCheck(char* line);
// Readers for the flat JSON objects of the serial protocol (no nesting, no escapes).
bool jsonString(const char* json, const char* key, char* out, size_t cap);
bool jsonLong(const char* json, const char* key, long* out);  // numbers; true/false -> 1/0

// ---- self-test against the frozen vectors (crypto checks only where crypto exists).
// Returns the number of failures; *firstFail names the first failing check.
int selfTest(const char** firstFail = nullptr);

}  // namespace NextIoTRadio
