# NextIoT Radio

[![CI](https://github.com/nextlabs-iot/nextiot-arduino-radio/actions/workflows/ci.yml/badge.svg)](https://github.com/nextlabs-iot/nextiot-arduino-radio/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/nextlabs-iot/nextiot-arduino-radio?sort=semver)](https://github.com/nextlabs-iot/nextiot-arduino-radio/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

The encrypted ESP-NOW protocol between NextIoT radio sensors and their
gateway: frames, a key per sensor (HKDF from the site key, AES-128-GCM),
replay protection, temperature and humidity records, send slots, the
gateway's serial line framing, and a self-test against the protocol's test
vectors. No `String`, no heap. Encryption needs an ESP32; an ESP8266 gets the
codec. Needs no other library, not even NextIoT Core.

```cpp
#include <NextIoTRadio.h>

void setup() {
  Serial.begin(115200);
  const char* failed = nullptr;
  if (NextIoTRadio::selfTest(&failed) == 0) Serial.println("Radio protocol OK");
  else Serial.printf("Radio protocol FAILED: %s
", failed);
}

void loop() {}
```

## Install

1. Arduino IDE: **Tools > Manage Libraries...**, search for **NextIoTRadio**
   and install it.
2. Or download the zip, from **NextIoT > Libraries > NextIoT Radio** or from
   the [releases](https://github.com/nextlabs-iot/nextiot-arduino-radio/releases), and add it with
   **Sketch > Include Library > Add .ZIP Library...**
3. Boards: *esp32* by Espressif 3.x (or *esp8266* 3.1 for the codec).

The all-in-one **NextIoT** library (NextIoT for Arduino) holds the same files; install one of
the two.

## Examples

| Example | Shows |
|---|---|
| RadioLink | Self-test, MAC and send slot on this board |

The full guide (every option, the wire protocol, troubleshooting) is the README of **NextIoT for Arduino**, the all-in-one library; the calls are the same there.
