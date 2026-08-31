#include <WiFi.h>

const char* ssid = "mbala";
const char* password = "356102020";

void setup() {

  Serial.begin(115200);

  WiFi.begin(ssid, password);

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println("");

  Serial.print("Gateway: ");
  Serial.println(WiFi.gatewayIP());
}

void loop() {

}