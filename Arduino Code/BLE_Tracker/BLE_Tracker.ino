#include <NimBLEDevice.h>
#include "mbedtls/md.h"
#include "esp_timer.h"
#if __has_include("host/ble_hs.h")
#include "host/ble_hs.h"
#endif

#define ROTATE_ADDRESS 1      // set to 0 if the sketch fails to compile or the log shows an address error
#define SLOT_SECONDS 900      // new ID every 15 minutes

// Your secret (line 2 of the Python output)
static const uint8_t SECRET[32] = { generated secret code
};

#define SYNC_SERVICE_UUID "f1e2d3c4-0001-4000-8000-00805f9b34fb"
#define SYNC_CHAR_UUID    "f1e2d3c4-0002-4000-8000-00805f9b34fb"

NimBLEServer* pServer;
NimBLECharacteristic* pSync;
NimBLEAdvertising* pAdv;

bool synced = false;
int64_t unixOffset = 0;      // unix time = unixOffset + uptime seconds
int64_t currentSlot = -1;    // -1 = refresh needed, -2 = unsynced advert active

int64_t uptimeSec() { return esp_timer_get_time() / 1000000; }
int64_t nowUnix() { return unixOffset + uptimeSec(); }

void hmac256(const uint8_t* msg, size_t len, uint8_t out[32]) {
  const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_hmac(info, SECRET, 32, msg, len, out);
}

void idForSlot(int64_t slot, uint8_t id[16]) {
  uint8_t msg[8];
  for (int i = 7; i >= 0; i--) { msg[i] = slot & 0xFF; slot >>= 8; }  // big-endian
  uint8_t full[32];
  hmac256(msg, 8, full);
  memcpy(id, full, 16);
}

void unsyncedId(uint8_t id[16]) {
  const uint8_t msg[8] = {'u','n','s','y','n','c','e','d'};
  uint8_t full[32];
  hmac256(msg, 8, full);
  memcpy(id, full, 16);
}

void publishAdvert(const uint8_t id[16], bool isSynced) {
  uint8_t d[27];
  // Complete list of 16-bit service UUIDs: 0xA7A6 (lets phones filter the scan)
  d[0] = 3;
  d[1] = 0x03;
  d[2] = 0xA6;
  d[3] = 0xA7;
  // Manufacturer data: company 0xFFFF, 'F','T', 16-byte ID, status
  d[4] = 22;
  d[5] = 0xFF;
  d[6] = 0xFF;
  d[7] = 0xFF;
  d[8] = 'F';
  d[9] = 'T';
  memcpy(&d[10], id, 16);
  d[26] = isSynced ? 1 : 0;

  pAdv->stop();

#if ROTATE_ADDRESS
  uint8_t addr[6];
  memcpy(addr, id, 6);
  addr[5] |= 0xC0;   // static random address: top two bits set
  int rc = ble_hs_id_set_rnd(addr);
  Serial.printf("address rotate rc=%d\n", rc);
#endif

  NimBLEAdvertisementData ad;
  ad.addData(d, sizeof(d));
  pAdv->setAdvertisementData(ad);
  pAdv->start();
}

void handleSync(const uint8_t* b) {
  uint32_t t = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
  uint8_t msg[8] = {'s','y','n','c', b[0], b[1], b[2], b[3]};
  uint8_t mac[32];
  hmac256(msg, 8, mac);
  if (memcmp(mac, b + 4, 8) != 0) {
    Serial.println("sync rejected: bad signature");
    return;
  }
  if (t < 1700000000UL) {
    Serial.println("sync rejected: implausible time");
    return;
  }
  if (synced) {
    int64_t diff = (int64_t)t - nowUnix();
    if (diff > 300 || diff < -300) {
      Serial.println("sync rejected: too far from current time (replay?)");
      return;
    }
  }
  unixOffset = (int64_t)t - uptimeSec();
  synced = true;
  currentSlot = -1;   // force a new advert
  Serial.printf("clock synced, unix=%u\n", t);
}

void setup() {
  Serial.begin(115200);
  delay(500);

  NimBLEDevice::init("");
#if ROTATE_ADDRESS
  NimBLEDevice::setOwnAddrType(BLE_OWN_ADDR_RANDOM);
#endif

  pServer = NimBLEDevice::createServer();
  NimBLEService* svc = pServer->createService(SYNC_SERVICE_UUID);
  pSync = svc->createCharacteristic(SYNC_CHAR_UUID, NIMBLE_PROPERTY::WRITE);
  svc->start();

  pAdv = NimBLEDevice::getAdvertising();
  pAdv->setMinInterval(160);    // 100 ms (was 800 = 500 ms): about 7-10 readings a second at the phone
  pAdv->setMaxInterval(240);    // 150 ms (was 1600 = 1 s)

  Serial.println("Tag started (waiting for clock sync)");
}

void loop() {
  // Check for a clock-sync write from the owner app
  {
    auto v = pSync->getValue();
    if (v.length() == 12) {
      uint8_t b[12];
      memcpy(b, v.data(), 12);
      uint8_t zero = 0;
      pSync->setValue(&zero, 1);
      handleSync(b);
    }
  }

  uint8_t id[16];
  if (!synced) {
    if (currentSlot != -2) {
      currentSlot = -2;
      unsyncedId(id);
      publishAdvert(id, false);
      Serial.println("advertising UNSYNCED id");
    }
  } else {
    int64_t slot = nowUnix() / SLOT_SECONDS;
    if (slot != currentSlot) {
      currentSlot = slot;
      idForSlot(slot, id);
      publishAdvert(id, true);
      Serial.printf("slot %lld  id=", (long long)slot);
      for (int i = 0; i < 16; i++) Serial.printf("%02x", id[i]);
      Serial.println();
    }
  }

  // Keep advertising after a connection ends
  if (pServer->getConnectedCount() == 0 && !pAdv->isAdvertising()) {
    pAdv->start();
  }
  delay(500);
}