// NextIoT Radio: check the ESP-NOW sensor protocol on this board.
//
// Sensors that are too many or too far for Wi-Fi talk ESP-NOW to a gateway
// radio, and the gateway forwards their data to NextIoT. This sketch runs the
// protocol self-test (keys, AES-GCM frames, bodies, serial lines) against the
// frozen test vectors and prints this board's MAC and send slot.
// Only NextIoTRadio.h is included, so none of the HTTPS/MQTT client is linked.

#include <NextIoTRadio.h>

#if defined(ESP32)
#include <WiFi.h>
#include <esp_mac.h>
#endif

void setup() {
  Serial.begin(115200);
  delay(1500);
  const char* failed = nullptr;
  const int failures = NextIoTRadio::selfTest(&failed);
  if (failures) {
    Serial.println(String("Radio self-test FAILED (") + failures + "): " + failed);
  } else {
    Serial.println("Radio self-test passed");
  }
#if defined(ESP32)
  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  char text[18];
  NextIoTRadio::macToString(mac, text);
  Serial.printf("MAC %s, send slot %lu ms into each 60 s interval\n", text,
                (unsigned long)NextIoTRadio::slotMs(mac, 60));
#else
  Serial.println("Encrypted frames need an ESP32; this board has the codec only.");
#endif
}

void loop() {}
