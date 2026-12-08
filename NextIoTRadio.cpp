// NextIoT Radio protocol v1. See NextIoTRadio.h.
#include "NextIoTRadio.h"

#include <stdlib.h>
#include <string.h>

#if NEXTIOT_RADIO_HAS_CRYPTO
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#endif

namespace NextIoTRadio {

const uint8_t kBroadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

namespace {
const char kSalt[] = "sensor-gw/v1";

inline void put16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
inline uint16_t get16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
inline uint32_t get32(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
inline int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
// Position just after `"key":` (spaces allowed around ':'), or null.
const char* jsonFind(const char* json, const char* key) {
  if (!json || !key) return nullptr;
  const size_t kl = strlen(key);
  for (const char* p = strchr(json, '"'); p; p = strchr(p + 1, '"')) {
    if (strncmp(p + 1, key, kl) == 0 && p[1 + kl] == '"') {
      const char* q = p + 2 + kl;
      while (*q == ' ') ++q;
      if (*q != ':') continue;
      ++q;
      while (*q == ' ') ++q;
      return q;
    }
  }
  return nullptr;
}
}  // namespace

const char* why(int r) {
  switch (r) {
    case OK: return "ok";
    case E_FOREIGN: return "foreign";
    case E_VERSION: return "version";
    case E_FORMAT: return "format";
    case E_AUTH: return "auth";
    default: return "internal";
  }
}

// ------------------------------------------------------------------ header
int parseHeader(const uint8_t* f, size_t len, Header* h) {
  if (!f || len < kHeaderLen + kTagLen || len > kMaxFrame || f[0] != kMagic) return E_FOREIGN;
  if (f[1] != kVersion) return E_VERSION;
  if (f[2] < DATA || f[2] > ACK) return E_FORMAT;
  if (h) {
    h->type = f[2];
    h->flags = f[3];
    memcpy(h->src, f + 4, 6);
    memcpy(h->dst, f + 10, 6);
    h->boot = get32(f + 16);
    h->seq = get32(f + 20);
  }
  return OK;
}

void packHeader(const Header& h, uint8_t out[kHeaderLen]) {
  out[0] = kMagic;
  out[1] = kVersion;
  out[2] = h.type;
  out[3] = h.flags;
  memcpy(out + 4, h.src, 6);
  memcpy(out + 10, h.dst, 6);
  put32(out + 16, h.boot);
  put32(out + 20, h.seq);
}

bool isUplink(uint8_t t) { return t == DATA || t == ALERT || t == DISCOVER; }

void nonce(const uint8_t src[6], uint32_t boot, uint32_t seq, uint8_t out[12]) {
  memcpy(out, src + 2, 4);
  put32(out + 4, boot);
  put32(out + 8, seq);
}

// ------------------------------------------------------------------ crypto
#if NEXTIOT_RADIO_HAS_CRYPTO
bool hkdf16(const uint8_t* ikm, size_t ikmLen, const uint8_t* salt, size_t saltLen,
            const uint8_t* info, size_t infoLen, uint8_t out[16]) {
  // RFC 5869 with SHA-256; 16 bytes need one expand block: T1 = HMAC(PRK, info | 0x01).
  // mbedtls_hkdf() is not used: MBEDTLS_HKDF_C is off in the Arduino-ESP32 core.
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  uint8_t prk[32], t[32], buf[64];
  if (!md || infoLen > sizeof(buf) - 1) return false;
  if (mbedtls_md_hmac(md, salt, saltLen, ikm, ikmLen, prk)) return false;
  memcpy(buf, info, infoLen);
  buf[infoLen] = 0x01;
  const bool ok = mbedtls_md_hmac(md, prk, sizeof(prk), buf, infoLen + 1, t) == 0;
  if (ok) memcpy(out, t, 16);
  memset(prk, 0, sizeof(prk));
  memset(t, 0, sizeof(t));
  return ok;
}

bool deriveKeys(const uint8_t master[kKeyLen], const uint8_t mac[6], uint8_t kUp[kKeyLen], uint8_t kDown[kKeyLen]) {
  uint8_t info[10];
  memcpy(info, "up", 2);
  memcpy(info + 2, mac, 6);
  if (!hkdf16(master, kKeyLen, (const uint8_t*)kSalt, sizeof(kSalt) - 1, info, 8, kUp)) return false;
  memcpy(info, "down", 4);
  memcpy(info + 4, mac, 6);
  return hkdf16(master, kKeyLen, (const uint8_t*)kSalt, sizeof(kSalt) - 1, info, 10, kDown);
}

int sealFrame(const uint8_t key[kKeyLen], const Header& h, const uint8_t* pt, size_t ptLen,
              uint8_t* frame, size_t* frameLen) {
  if (!key || !frame || ptLen > kMaxPlaintext || (ptLen && !pt)) return E_INTERNAL;
  packHeader(h, frame);
  uint8_t iv[12];
  nonce(h.src, h.boot, h.seq, iv);
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 128);
  if (!rc) rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, ptLen, iv, sizeof(iv), frame, kHeaderLen,
                                          pt, frame + kHeaderLen, kTagLen, frame + kHeaderLen + ptLen);
  mbedtls_gcm_free(&ctx);
  if (rc) return E_INTERNAL;
  if (frameLen) *frameLen = kHeaderLen + ptLen + kTagLen;
  return OK;
}

int openFrame(const uint8_t key[kKeyLen], const uint8_t* frame, size_t len, Header* h,
              uint8_t* pt, size_t* ptLen) {
  Header hh;
  const int r = parseHeader(frame, len, &hh);
  if (r != OK) return r;
  if (!key || !pt) return E_INTERNAL;
  const size_t n = len - kHeaderLen - kTagLen;
  uint8_t iv[12];
  nonce(hh.src, hh.boot, hh.seq, iv);
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 128);
  if (rc) { mbedtls_gcm_free(&ctx); return E_INTERNAL; }
  rc = mbedtls_gcm_auth_decrypt(&ctx, n, iv, sizeof(iv), frame, kHeaderLen, frame + kHeaderLen + n, kTagLen,
                                frame + kHeaderLen, pt);
  mbedtls_gcm_free(&ctx);
  if (rc == MBEDTLS_ERR_GCM_AUTH_FAILED) { memset(pt, 0, n); return E_AUTH; }
  if (rc) return E_INTERNAL;
  if (h) *h = hh;
  if (ptLen) *ptLen = n;
  return OK;
}
#endif

// ------------------------------------------------------------------ bodies
size_t encodeUplink(const Status& s, const Record* recs, uint8_t n, uint8_t* out) {
  if (!out || n > kMaxRecords || (n && !recs)) return 0;
  put16(out, s.fw);
  put16(out + 2, s.cfgVer);
  put16(out + 4, (uint16_t)s.tMaxC100);
  put16(out + 6, s.intervalS);
  put16(out + 8, s.holdS);
  out[10] = (uint8_t)s.ackRssi;
  out[11] = s.resetReason;
  out[12] = s.pending;
  out[13] = s.flags;
  out[14] = n;
  uint8_t* p = out + kStatusLen;
  for (uint8_t i = 0; i < n; ++i, p += kRecordLen) {
    const Record& r = recs[i];
    put32(p, r.sampleSeq);
    put32(p + 4, r.ageS);
    put16(p + 8, (uint16_t)r.tempC100);
    put16(p + 10, r.rhC100);
    p[12] = r.state;
    p[13] = r.rflags;
  }
  return kStatusLen + (size_t)n * kRecordLen;
}

int decodeUplink(const uint8_t* pt, size_t len, Status* s, Record* recs, uint8_t* n) {
  if (!pt || len < kStatusLen) return E_FORMAT;
  const uint8_t cnt = pt[14];
  if (cnt > kMaxRecords || len != kStatusLen + (size_t)cnt * kRecordLen) return E_FORMAT;
  const uint8_t* p = pt + kStatusLen;
  for (uint8_t i = 0; i < cnt; ++i) {
    if (p[i * kRecordLen + 12] > ST_RECOVERED) return E_FORMAT;
  }
  if (s) {
    s->fw = get16(pt);
    s->cfgVer = get16(pt + 2);
    s->tMaxC100 = (int16_t)get16(pt + 4);
    s->intervalS = get16(pt + 6);
    s->holdS = get16(pt + 8);
    s->ackRssi = (int8_t)pt[10];
    s->resetReason = pt[11];
    s->pending = pt[12];
    s->flags = pt[13];
  }
  if (recs) {
    for (uint8_t i = 0; i < cnt; ++i, p += kRecordLen) {
      recs[i].sampleSeq = get32(p);
      recs[i].ageS = get32(p + 4);
      recs[i].tempC100 = (int16_t)get16(p + 8);
      recs[i].rhC100 = get16(p + 10);
      recs[i].state = p[12];
      recs[i].rflags = p[13];
    }
  }
  if (n) *n = cnt;
  return OK;
}

size_t encodeDown(const Down& d, uint8_t out[kDownLen]) {
  put32(out, d.ackedBoot);
  put32(out + 4, d.ackedSeq);
  put32(out + 8, d.unixS);
  put16(out + 12, d.unixMs);
  out[14] = d.timeFlags;
  out[15] = (uint8_t)d.rxRssi;
  put16(out + 16, d.cfgVer);
  put16(out + 18, (uint16_t)d.tMaxC100);
  put16(out + 20, d.intervalS);
  put16(out + 22, d.holdS);
  out[24] = d.cmd;
  return kDownLen;
}

int decodeDown(const uint8_t* pt, size_t len, Down* d) {
  if (!pt || len != kDownLen) return E_FORMAT;
  if (d) {
    d->ackedBoot = get32(pt);
    d->ackedSeq = get32(pt + 4);
    d->unixS = get32(pt + 8);
    d->unixMs = get16(pt + 12);
    d->timeFlags = pt[14];
    d->rxRssi = (int8_t)pt[15];
    d->cfgVer = get16(pt + 16);
    d->tMaxC100 = (int16_t)get16(pt + 18);
    d->intervalS = get16(pt + 20);
    d->holdS = get16(pt + 22);
    d->cmd = pt[24];
  }
  return OK;
}

// ------------------------------------------------------------------ rules and helpers
bool isNewer(uint32_t boot, uint32_t seq, bool haveLast, uint32_t lastBoot, uint32_t lastSeq) {
  return !haveLast || boot > lastBoot || (boot == lastBoot && seq > lastSeq);
}

uint32_t fnv1a32(const uint8_t* data, size_t len) {
  uint32_t h = 0x811C9DC5u;
  for (size_t i = 0; i < len; ++i) { h ^= data[i]; h *= 0x01000193u; }
  return h;
}

uint32_t slotMs(const uint8_t mac[6], uint16_t intervalS) {
  return intervalS ? fnv1a32(mac, 6) % ((uint32_t)intervalS * 1000u) : 0;
}

bool configValid(int16_t tMax, uint16_t interval, uint16_t hold) {
  return tMax >= kTmaxMin && tMax <= kTmaxMax && interval >= kIntervalMin && interval <= kIntervalMax &&
         hold <= kHoldMax;
}

void macToString(const uint8_t mac[6], char out[18]) {
  static const char hx[] = "0123456789ABCDEF";
  for (int i = 0; i < 6; ++i) {
    out[i * 3] = hx[mac[i] >> 4];
    out[i * 3 + 1] = hx[mac[i] & 15];
    out[i * 3 + 2] = i < 5 ? ':' : '\0';
  }
}

bool parseMac(const char* s, uint8_t out[6]) {
  if (!s) return false;
  for (int i = 0; i < 6; ++i) {
    const int a = hexVal(s[0]), b = a < 0 ? -1 : hexVal(s[1]);
    if (b < 0) return false;
    out[i] = (uint8_t)(a << 4 | b);
    s += 2;
    if (i < 5) {
      if (*s != ':' && *s != '-') return false;
      ++s;
    }
  }
  return *s == '\0';
}

void hexEncode(const uint8_t* d, size_t len, char* out) {
  static const char hx[] = "0123456789abcdef";
  for (size_t i = 0; i < len; ++i) { out[2 * i] = hx[d[i] >> 4]; out[2 * i + 1] = hx[d[i] & 15]; }
  out[2 * len] = '\0';
}

bool hexDecode(const char* hex, uint8_t* out, size_t outLen) {
  if (!hex || strlen(hex) != 2 * outLen) return false;
  for (size_t i = 0; i < outLen; ++i) {
    const int a = hexVal(hex[2 * i]), b = hexVal(hex[2 * i + 1]);
    if (a < 0 || b < 0) return false;
    out[i] = (uint8_t)(a << 4 | b);
  }
  return true;
}

// ------------------------------------------------------------------ serial lines
uint16_t crc16(const uint8_t* d, size_t len) {
  uint16_t crc = 0xFFFF;
  for (size_t i = 0; i < len; ++i) {
    crc ^= (uint16_t)d[i] << 8;
    for (int b = 0; b < 8; ++b) crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
  }
  return crc;
}

size_t lineSeal(char* buf, size_t len, size_t cap) {
  static const char hx[] = "0123456789ABCDEF";
  if (!buf || len + 7 > cap) return 0;
  const uint16_t c = crc16((const uint8_t*)buf, len);
  buf[len] = '*';
  buf[len + 1] = hx[(c >> 12) & 15];
  buf[len + 2] = hx[(c >> 8) & 15];
  buf[len + 3] = hx[(c >> 4) & 15];
  buf[len + 4] = hx[c & 15];
  buf[len + 5] = '\n';
  buf[len + 6] = '\0';
  return len + 6;
}

int lineCheck(char* line) {
  if (!line) return -1;
  size_t len = strlen(line);
  if (len && line[len - 1] == '\r') line[--len] = '\0';
  if (line[0] != '{') return 0;
  char* star = strrchr(line, '*');
  if (!star || line + len - star != 5) return -1;
  uint16_t want = 0;
  for (int i = 1; i <= 4; ++i) {
    const int v = hexVal(star[i]);
    if (v < 0) return -1;
    want = (uint16_t)(want << 4 | v);
  }
  if (crc16((const uint8_t*)line, (size_t)(star - line)) != want) return -1;
  *star = '\0';
  return 1;
}

bool jsonString(const char* json, const char* key, char* out, size_t cap) {
  const char* p = jsonFind(json, key);
  if (!p || *p != '"' || !out || !cap) return false;
  ++p;
  const char* e = strchr(p, '"');
  if (!e || (size_t)(e - p) >= cap) return false;
  memcpy(out, p, (size_t)(e - p));
  out[e - p] = '\0';
  return true;
}

bool jsonLong(const char* json, const char* key, long* out) {
  const char* p = jsonFind(json, key);
  if (!p || !out) return false;
  if (strncmp(p, "true", 4) == 0) { *out = 1; return true; }
  if (strncmp(p, "false", 5) == 0) { *out = 0; return true; }
  char* end = nullptr;
  const long v = strtol(p, &end, 10);
  if (end == p) return false;
  *out = v;
  return true;
}

// ------------------------------------------------------------------ self-test
namespace {
// Inputs and outputs of docs/PROTOCOL.md section 10 (generated by tests/test_protocol.py --vectors).
const uint8_t kVecMaster[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
const uint8_t kVecSensor[6] = {0x24, 0x0A, 0xC4, 0x12, 0x34, 0x56};
const uint8_t kVecRx[6] = {0x24, 0x0A, 0xC4, 0xAB, 0xCD, 0xEF};
const char kVecUplinkPt[] =
    "00010300ac0d3c00b400c601000102780000000a0000002909a011000079000000000000002f0992110100";
const char kVecDownPt[] = "070000002a0000000016156bfa0001c30300ac0d3c00b40001";
const char kVecLine[] = "{\"t\":\"hb\",\"rx\":\"24:0A:C4:AB:CD:EF\",\"up\":12}*5F31\n";
#if NEXTIOT_RADIO_HAS_CRYPTO
const char kVecKUp[] = "a1bbafa78813530cefaa1b937c8cca83";
const char kVecKDown[] = "db1c5ee46f199736fc7d8f4d02d79a35";
const char kVecDataFrame[] =
    "53010100240ac4123456240ac4abcdef070000002a0000000d316054a06b84c26cfe67b008f32501a7c015f5"
    "caceeabffd7be2d56c23c0053936805509aab94b314bdc3275913607ada95db1a1e82dbe135676";
const char kVecAckFrame[] =
    "53010500240ac4abcdef240ac412345603000000e8030000131b5ca1597d91f079767a4e4f8a8b2faf53777447"
    "5344b46a2eef6ade95ae891347a8a4f05283c5ae";
#endif

bool sameHex(const uint8_t* data, size_t len, const char* hex) {
  char buf[2 * kMaxFrame + 1];
  if (len > kMaxFrame) return false;
  hexEncode(data, len, buf);
  return strcmp(buf, hex) == 0;
}
}  // namespace

int selfTest(const char** firstFail) {
  int fails = 0;
  const char* first = nullptr;
  auto check = [&](bool ok, const char* name) {
    if (!ok) { if (!first) first = name; ++fails; }
  };

  check(crc16((const uint8_t*)"123456789", 9) == 0x29B1, "crc16 check value");
  check(fnv1a32((const uint8_t*)"foobar", 6) == 0xBF9CF968u, "fnv1a32 foobar");
  check(slotMs(kVecSensor, 60) == 15991 && slotMs(kVecSensor, 300) == 75991, "slot_ms");

  Status st = {0x0100, 3, 3500, 60, 180, -58, 1, 0, SF_TIME_SYNCED};
  Record recs[2] = {{120, 10, 2345, 4512, ST_NORMAL, 0}, {121, 0, 2351, 4498, ST_PENDING, 0}};
  uint8_t up[kMaxPlaintext];
  const size_t upLen = encodeUplink(st, recs, 2, up);
  check(upLen == kStatusLen + 2 * kRecordLen && sameHex(up, upLen, kVecUplinkPt), "uplink body");
  Status st2;
  Record r2[kMaxRecords];
  uint8_t n2 = 0;
  check(decodeUplink(up, upLen, &st2, r2, &n2) == OK && n2 == 2 && r2[1].sampleSeq == 121 &&
            r2[1].state == ST_PENDING && st2.ackRssi == -58 && st2.tMaxC100 == 3500,
        "uplink decode");
  check(decodeUplink(up, upLen - 1, nullptr, nullptr, nullptr) == E_FORMAT, "uplink length check");

  Down dn = {7, 42, 1796544000u, 250, TF_TIME_VALID, -61, 3, 3500, 60, 180, CMD_IDENTIFY};
  uint8_t dp[kDownLen];
  encodeDown(dn, dp);
  check(sameHex(dp, kDownLen, kVecDownPt), "downlink body");

  char line[96];
  const char* js = "{\"t\":\"hb\",\"rx\":\"24:0A:C4:AB:CD:EF\",\"up\":12}";
  memcpy(line, js, strlen(js) + 1);
  check(lineSeal(line, strlen(js), sizeof(line)) && strcmp(line, kVecLine) == 0, "line seal");
  line[strlen(line) - 1] = '\0';  // drop '\n'
  char mac[18];
  long upS = 0;
  check(lineCheck(line) == 1 && jsonString(line, "rx", mac, sizeof(mac)) && strcmp(mac, "24:0A:C4:AB:CD:EF") == 0 &&
            jsonLong(line, "up", &upS) && upS == 12,
        "line check + json");

  check(isNewer(5, 11, true, 5, 10) && !isNewer(5, 10, true, 5, 10) && isNewer(6, 0, true, 5, 999) &&
            !isNewer(4, 99, true, 5, 0) && isNewer(0, 0, false, 0, 0),
        "replay rule");

#if NEXTIOT_RADIO_HAS_CRYPTO
  uint8_t kUp[16], kDown[16];
  check(deriveKeys(kVecMaster, kVecSensor, kUp, kDown) && sameHex(kUp, 16, kVecKUp) && sameHex(kDown, 16, kVecKDown),
        "key derivation");
  uint8_t frame[kMaxFrame];
  size_t fl = 0;
  Header h = {DATA, 0, {0}, {0}, 7, 42};
  memcpy(h.src, kVecSensor, 6);
  memcpy(h.dst, kVecRx, 6);
  check(sealFrame(kUp, h, up, upLen, frame, &fl) == OK && sameHex(frame, fl, kVecDataFrame), "DATA frame");
  uint8_t pt[kMaxPlaintext];
  size_t pl = 0;
  Header ho;
  check(openFrame(kUp, frame, fl, &ho, pt, &pl) == OK && pl == upLen && memcmp(pt, up, upLen) == 0 && ho.seq == 42,
        "DATA open");
  frame[30] ^= 1;
  check(openFrame(kUp, frame, fl, &ho, pt, &pl) == E_AUTH, "tamper rejected");
  Header ha = {ACK, 0, {0}, {0}, 3, 1000};
  memcpy(ha.src, kVecRx, 6);
  memcpy(ha.dst, kVecSensor, 6);
  check(sealFrame(kDown, ha, dp, kDownLen, frame, &fl) == OK && sameHex(frame, fl, kVecAckFrame), "ACK frame");
  memset(kUp, 0, sizeof(kUp));
  memset(kDown, 0, sizeof(kDown));
#endif
  (void)kVecMaster;
  (void)kVecRx;
  if (firstFail) *firstFail = first;
  return fails;
}

}  // namespace NextIoTRadio
