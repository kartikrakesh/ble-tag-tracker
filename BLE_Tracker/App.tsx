import { Buffer } from 'buffer';
import React, { useState, useEffect, useRef } from 'react';
import {
  View,
  Text,
  TouchableOpacity,
  ScrollView,
  StyleSheet,
  PermissionsAndroid,
  Platform,
  SafeAreaView,
  StatusBar,
  ActivityIndicator,
  Linking,
  Vibration,
  TextInput,
  NativeModules,
} from 'react-native';
import { WebView } from 'react-native-webview';
import { BleManager, ScanMode } from 'react-native-ble-plx';
import Geolocation from '@react-native-community/geolocation';
import AsyncStorage from '@react-native-async-storage/async-storage';
import { getApp } from '@react-native-firebase/app';
import {
  getFirestore,
  doc,
  setDoc,
  getDoc,
  collection,
  addDoc,
  getDocs,
  onSnapshot,
  serverTimestamp,
  Timestamp,
} from '@react-native-firebase/firestore';
import { getAuth, signInAnonymously, onAuthStateChanged } from '@react-native-firebase/auth';
import {
  initializeAppCheck,
  ReactNativeFirebaseAppCheckProvider,
} from '@react-native-firebase/app-check';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { randomBytes } from '@noble/ciphers/webcrypto';
import ProximityFinder, { pushRssi } from './ProximityFinder';
// Your own App Check debug token lives in secrets.ts, which is not committed to Git.
// Copy secrets.example.ts to secrets.ts and register the same value in the Firebase console:
// App Check > Apps > (your Android app) > three-dot menu > Manage debug tokens > Add.
import { APP_CHECK_DEBUG_TOKEN } from './secrets';

Geolocation.setRNConfiguration({
  skipPermissionRequests: false,
  authorizationLevel: 'whenInUse',
  locationProvider: 'auto',
});

// ---------- Config ----------
// Firebase project: set by android/app/google-services.json, not by this file.
const APP_CHECK_DEBUG = true; // App Check debug token: set false only for Play Store builds
// DEMO ONLY. true = also store readable lat/lng fields next to the encrypted report, so you can
// see them in the Firebase console. This removes the privacy protection: keep it false for real
// use. It has nothing to do with APP_CHECK_DEBUG above.
const PLAIN_DEBUG = false;

const SYNC_SVC = 'f1e2d3c4-0001-4000-8000-00805f9b34fb';
const SYNC_CHAR = 'f1e2d3c4-0002-4000-8000-00805f9b34fb';
const SCAN_UUID = '0000a7a6-0000-1000-8000-00805f9b34fb';
const SLOT_MS = 900000;
const UPLOAD_MS = 5000; // finder reports each tag at most every 5 s
const POINT_MS = 10000; // route point at least every 10 s while the tag is heard...
const POINT_M = 15; // ...or sooner after moving this many metres
const MAX_PENDING_PTS = 600; // stop queuing route points beyond this many unsent
const SYNC_RETRY_MS = 10000; // owner retries clock sync every 10 s
const REPORT_TTL_MS = 7 * 24 * 3600 * 1000;
const LOW_BATT = 20;
const STALK_MIN_MS = 8 * 60000;
const STALK_MIN_M = 150;
const CLOSE_ON = -75; // stronger than this: switch to close finding
const CLOSE_OFF = -85; // weaker than this: back to the map
const UI_MS = 400; // owner screen refreshes at most this often; the finder gets every reading
const TOP_PAD = (Platform.OS === 'android' ? StatusBar.currentHeight ?? 24 : 0) + 8;

type Mode = 'owner' | 'finder';

interface Coords {
  latitude: number;
  longitude: number;
}
interface Point extends Coords {
  ts: number;
}
interface Banner {
  title: string;
  text: string;
  directions: boolean;
}

const FinderService = NativeModules.FinderService as
  | {
      start(): Promise<boolean>;
      stop(): Promise<boolean>;
      batteryPercent(): Promise<number>;
      alert(title: string, text: string): void;
    }
  | undefined;

// ---------- Crypto (must match the firmware) ----------
const hexOf = (u: Uint8Array) =>
  Array.from(u)
    .map(x => x.toString(16).padStart(2, '0'))
    .join('');

function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(h.substr(i * 2, 2), 16);
  }
  return out;
}

const ascii = (s: string) => Uint8Array.from(Array.from(s).map(c => c.charCodeAt(0)));

function slotMsg(slot: number): Uint8Array {
  const m = new Uint8Array(8);
  let v = slot;
  for (let i = 7; i >= 0; i--) {
    m[i] = v % 256;
    v = Math.floor(v / 256);
  }
  return m;
}

const idForSlot = (secret: Uint8Array, slot: number) =>
  hmac(sha256, secret, slotMsg(slot)).slice(0, 16);

const unsyncedId = (secret: Uint8Array) => hmac(sha256, secret, ascii('unsynced')).slice(0, 16);

// Firestore document name: unlinkable without the secret
const docIdOf = (id: Uint8Array) => hexOf(sha256(id));

// Report encryption key: derived from the ID, which the server never sees
const reportKey = (id: Uint8Array) => hmac(sha256, id, ascii('report-key'));

function encryptReport(id: Uint8Array, lat: number, lng: number, rssi: number, seenMs: number) {
  const p = new Uint8Array(13);
  const dv = new DataView(p.buffer);
  dv.setInt32(0, Math.round(lat * 1e6), true);
  dv.setInt32(4, Math.round(lng * 1e6), true);
  dv.setInt8(8, Math.max(-128, Math.min(127, Math.round(rssi))));
  dv.setUint32(9, Math.floor(seenMs / 1000), true); // when the tag was actually heard
  const nonce = randomBytes(24);
  const ct = xchacha20poly1305(reportKey(id), nonce).encrypt(p);
  return {
    ct: Buffer.from(ct).toString('base64'),
    n: Buffer.from(nonce).toString('base64'),
  };
}

// seen = real sighting time in ms (null for older 9-byte reports)
function decryptReport(
  id: Uint8Array,
  ct: string,
  n: string
): (Coords & { seen: number | null }) | null {
  try {
    const p = xchacha20poly1305(
      reportKey(id),
      new Uint8Array(Buffer.from(n, 'base64'))
    ).decrypt(new Uint8Array(Buffer.from(ct, 'base64')));
    const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    return {
      latitude: dv.getInt32(0, true) / 1e6,
      longitude: dv.getInt32(4, true) / 1e6,
      seen: p.length >= 13 ? dv.getUint32(9, true) * 1000 : null,
    };
  } catch {
    return null;
  }
}

function syncPayload(secret: Uint8Array, unix: number): string {
  const t = new Uint8Array([unix & 255, (unix >>> 8) & 255, (unix >>> 16) & 255, (unix >>> 24) & 255]);
  const msg = new Uint8Array(8);
  msg.set(ascii('sync'), 0);
  msg.set(t, 4);
  const mac = hmac(sha256, secret, msg).slice(0, 8);
  const out = new Uint8Array(12);
  out.set(t, 0);
  out.set(mac, 4);
  return Buffer.from(out).toString('base64');
}

// Manufacturer data: FF FF 'F' 'T' id[16] status
function parseAdvert(data: string | null): { id: Uint8Array; synced: boolean } | null {
  if (!data) {
    return null;
  }
  const b = Buffer.from(data, 'base64');
  if (b.length < 21 || b[0] !== 0xff || b[1] !== 0xff || b[2] !== 0x46 || b[3] !== 0x54) {
    return null;
  }
  return { id: new Uint8Array(b.slice(4, 20)), synced: (b[20] & 1) === 1 };
}

function distM(lat1: number, lng1: number, lat2: number, lng2: number): number {
  const R = 6371000;
  const rad = (x: number) => (x * Math.PI) / 180;
  const dLat = rad(lat2 - lat1);
  const dLng = rad(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(rad(lat1)) * Math.cos(rad(lat2)) * Math.sin(dLng / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(a));
}

// ---------- Map ----------
const LEAFLET_HTML = `<!DOCTYPE html>
<html><head>
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no"/>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>html,body,#map{height:100%;margin:0;background:#111}</style>
</head><body><div id="map"></div>
<script>
var map = L.map('map').setView([20.59, 78.96], 4);
L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {maxZoom: 19, attribution: '&copy; OpenStreetMap'}).addTo(map);
var trailLine = L.polyline([], {color: '#2196F3', weight: 4}).addTo(map);
var tagMarker = null, startMarker = null, replayLine = null, replayMarker = null;
window.replaying = false;
function post(m) { window.ReactNativeWebView.postMessage(m); }
map.on('dragstart', function () { post('pan'); });

window.update = function (d) {
  if (window.replaying) { return; }
  if (d.trail) {
    trailLine.setLatLngs(d.trail);
    if (d.trail.length > 1) {
      if (!startMarker) {
        startMarker = L.circleMarker(d.trail[0], {radius: 9, color: '#fff', weight: 3, fillColor: '#4CAF50', fillOpacity: 1}).addTo(map);
      } else { startMarker.setLatLng(d.trail[0]); }
    } else if (startMarker) { map.removeLayer(startMarker); startMarker = null; }
  }
  if (d.tag) {
    if (!tagMarker) {
      tagMarker = L.circleMarker(d.tag, {radius: 11, color: '#fff', weight: 3, fillColor: '#FF5252', fillOpacity: 1}).addTo(map);
    } else { tagMarker.setLatLng(d.tag); }
    if (d.follow) {
      var z = map.getZoom() < 15 ? 17 : map.getZoom();
      map.setView(d.tag, z, {animate: true});
    }
  }
};

// Draws the route from its first (original) position to the latest one, with a moving marker.
window.replay = function (pts) {
  if (!pts || pts.length < 2) { return; }
  var rid = (window.rid || 0) + 1; window.rid = rid;
  window.replaying = true;
  var ll = pts.map(function (p) { return [p[0], p[1]]; });
  var n = ll.length - 1;
  var dur = Math.min(15000, Math.max(4000, n * 120));
  if (replayLine) { map.removeLayer(replayLine); }
  replayLine = L.polyline([ll[0]], {color: '#FFB300', weight: 5}).addTo(map);
  trailLine.setLatLngs([]);
  if (!startMarker) {
    startMarker = L.circleMarker(ll[0], {radius: 9, color: '#fff', weight: 3, fillColor: '#4CAF50', fillOpacity: 1}).addTo(map);
  } else { startMarker.setLatLng(ll[0]); }
  if (!replayMarker) {
    replayMarker = L.circleMarker(ll[0], {radius: 11, color: '#fff', weight: 3, fillColor: '#FF5252', fillOpacity: 1}).addTo(map);
  } else { replayMarker.setLatLng(ll[0]); }
  if (tagMarker) { map.removeLayer(tagMarker); tagMarker = null; }
  map.fitBounds(L.latLngBounds(ll), {padding: [30, 30], maxZoom: 18});
  var t0 = null, lastPct = -1;
  function frame(ts) {
    if (window.rid !== rid) { return; }
    if (t0 === null) { t0 = ts; }
    var f = Math.min(1, (ts - t0) / dur);
    var pos = f * n, i = Math.min(n - 1, Math.floor(pos)), r = pos - i;
    var a = ll[i], b = ll[i + 1];
    var cur = [a[0] + (b[0] - a[0]) * r, a[1] + (b[1] - a[1]) * r];
    replayLine.setLatLngs(ll.slice(0, i + 1).concat([cur]));
    replayMarker.setLatLng(cur);
    var pct = Math.round(f * 100);
    if (pct !== lastPct) { lastPct = pct; post('p:' + pct); }
    if (f < 1) { requestAnimationFrame(frame); }
    else {
      window.replaying = false;
      map.removeLayer(replayLine); replayLine = null;
      map.removeLayer(replayMarker); replayMarker = null;
      trailLine.setLatLngs(ll);
      post('done');
    }
  }
  requestAnimationFrame(frame);
};
post('ready');
</script></body></html>`;

function LeafletMap({
  tag,
  trail,
  following,
  onPan,
  replayKey,
  replayPts,
  onProgress,
}: {
  tag: Coords | null;
  trail: Coords[];
  following: boolean;
  onPan: () => void;
  replayKey: number;
  replayPts: number[][];
  onProgress: (pct: number | null) => void;
}) {
  const webRef = useRef<any>(null);
  const [ready, setReady] = useState(false);
  const [bump, setBump] = useState(0);
  const lastKey = useRef(replayKey);

  useEffect(() => {
    if (!ready) {
      return;
    }
    const data = {
      tag: tag ? [tag.latitude, tag.longitude] : null,
      trail: trail.map(t => [t.latitude, t.longitude]),
      follow: following,
    };
    webRef.current?.injectJavaScript(`window.update(${JSON.stringify(data)}); true;`);
  }, [ready, tag, trail, following, bump]);

  // a new replay request draws the route from its original position
  useEffect(() => {
    if (!ready || replayKey === lastKey.current) {
      return;
    }
    lastKey.current = replayKey;
    webRef.current?.injectJavaScript(`window.replay(${JSON.stringify(replayPts)}); true;`);
  }, [ready, replayKey]);

  return (
    <WebView
      ref={webRef}
      style={styles.web}
      originWhitelist={['*']}
      source={{ html: LEAFLET_HTML, baseUrl: 'https://localhost' }}
      javaScriptEnabled
      domStorageEnabled
      nestedScrollEnabled
      onMessage={(e: any) => {
        const msg: string = e.nativeEvent.data;
        if (msg === 'ready') {
          setReady(true);
        } else if (msg === 'pan') {
          onPan();
        } else if (msg.startsWith('p:')) {
          onProgress(parseInt(msg.slice(2), 10));
        } else if (msg === 'done') {
          onProgress(null);
          setBump(n => n + 1); // repaint the tag marker at the end of the route
        }
      }}
    />
  );
}

const fmtTime = (ts: number) =>
  new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

const agoText = (s: number) =>
  s < 60 ? `${s}s ago` : s < 3600 ? `${Math.floor(s / 60)} min ago` : `${Math.floor(s / 3600)} h ago`;

export default function App() {
  const [mode, setMode] = useState<Mode>('owner');
  const [loading, setLoading] = useState(true);
  const [now, setNow] = useState(Date.now());
  const [scrollEnabled, setScrollEnabled] = useState(true);
  const [following, setFollowing] = useState(true);
  const [scanNonce, setScanNonce] = useState(0);
  const [authReady, setAuthReady] = useState(false);
  const [secErr, setSecErr] = useState<string | null>(null);
  const [banner, setBanner] = useState<Banner | null>(null);

  // Owner state
  const [secretHex, setSecretHex] = useState<string | null>(null);
  const [secretInput, setSecretInput] = useState('');
  const [secretErr, setSecretErr] = useState<string | null>(null);
  const [points, setPoints] = useState<Point[]>([]);
  const [nearbyAt, setNearbyAt] = useState<number | null>(null);
  const [nearbyRssi, setNearbyRssi] = useState<number | null>(null);
  const [tagSynced, setTagSynced] = useState<boolean | null>(null);
  const [syncMsg, setSyncMsg] = useState<string | null>(null);
  const [searching, setSearching] = useState(false);
  const [stolen, setStolen] = useState(false);
  const [closeMode, setCloseMode] = useState(false);
  const [manualClose, setManualClose] = useState(false);

  // Finder state
  const [phoneCoords, setPhoneCoords] = useState<Coords | null>(null);
  const [uploads, setUploads] = useState(0);
  const [lastUpload, setLastUpload] = useState<number | null>(null);
  const [uploadErr, setUploadErr] = useState<string | null>(null);
  const [lastHeard, setLastHeard] = useState<number | null>(null);
  const [serviceOn, setServiceOn] = useState(false);
  const [serviceErr, setServiceErr] = useState<string | null>(null);
  const [lowBattery, setLowBattery] = useState(false);
  const [pending, setPending] = useState(0);
  const [pendingPts, setPendingPts] = useState(0);
  const [gpsErr, setGpsErr] = useState<string | null>(null);
  const [gpsSrc, setGpsSrc] = useState<string | null>(null);
  const [replayKey, setReplayKey] = useState(0);
  const [replayPts, setReplayPts] = useState<number[][]>([]);
  const [replayPct, setReplayPct] = useState<number | null>(null);

  const managerRef = useRef<BleManager | null>(null);
  const secretRef = useRef<Uint8Array | null>(null);
  const coordsRef = useRef<Coords | null>(null);
  const watchIdRef = useRef<number | null>(null);
  const watchId2Ref = useRef<number | null>(null);
  const goodFixAtRef = useRef(0);
  const lastUpRef = useRef<{ [k: string]: number }>({});
  const pointsRef = useRef<Map<string, Point>>(new Map());
  const stolenRef = useRef(false);
  const armedAtRef = useRef(0);
  const lastDeviceRef = useRef<string | null>(null);
  const syncingRef = useRef(false);
  const lastSyncTryRef = useRef(0);
  const authReadyRef = useRef(false);
  const smoothRef = useRef<number | null>(null);
  const hitsRef = useRef(0);
  const dismissedAtRef = useRef(0);
  const lastUiRef = useRef(0);
  // newest unsent reading per tag slot, and the slots that have a write waiting on the server
  const latestRef = useRef<
    Map<string, { id: Uint8Array; c: Coords; rssi: number; t: number }>
  >(new Map());
  const inflightRef = useRef<Set<string>>(new Set());
  const lastPtRef = useRef<{ [k: string]: { t: number; lat: number; lng: number } }>({});
  const pendingPtsRef = useRef(0);
  const newCountRef = useRef(0);
  const burstTimerRef = useRef<any>(null);
  const seenRef = useRef<
    Map<string, { t0: number; lat0: number; lng0: number; maxM: number; t1: number; alerted: boolean }>
  >(new Map());

  useEffect(() => {
    managerRef.current = new BleManager();
    init();
    secureFirebase();
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      clearInterval(timer);
      Vibration.cancel();
      stopWatch();
      managerRef.current?.destroy();
    };
  }, []);

  async function init() {
    const m = (await AsyncStorage.getItem('mode')) as Mode | null;
    const s = await AsyncStorage.getItem('secret_hex');
    if (m) {
      setMode(m);
    }
    if (s) {
      secretRef.current = hexToBytes(s);
      setSecretHex(s);
    }
    setLoading(false);
  }

  // ---------- App Check + anonymous sign-in ----------
  async function secureFirebase() {
    try {
      const provider = new ReactNativeFirebaseAppCheckProvider();
      provider.configure({
        android: {
          provider: APP_CHECK_DEBUG ? 'debug' : 'playIntegrity',
          debugToken: APP_CHECK_DEBUG_TOKEN,
        },
      });
      await initializeAppCheck(getApp(), { provider, isTokenAutoRefreshEnabled: true });
    } catch (e: any) {
      setSecErr('App Check: ' + String(e?.message ?? e));
    }
    const a = getAuth();
    // A remembered anonymous session is reported here even with no internet at all.
    onAuthStateChanged(a, user => {
      if (user) {
        authReadyRef.current = true;
        setAuthReady(true);
        setSecErr(cur => (cur && cur.startsWith('Sign-in') ? null : cur));
      }
    });
    const trySignIn = async (first: boolean) => {
      if (first) {
        // give the saved session a moment to be reported before creating a new one
        await new Promise<void>(r => setTimeout(() => r(), 1500));
      }
      if (authReadyRef.current) {
        return;
      }
      try {
        if (!a.currentUser) {
          await signInAnonymously(a);
        }
        authReadyRef.current = true;
        setAuthReady(true);
        setSecErr(cur => (cur && cur.startsWith('Sign-in') ? null : cur));
      } catch (e: any) {
        setSecErr('Sign-in: ' + String(e?.message ?? e) + ' (retrying)');
        setTimeout(() => trySignIn(false), 10000);
      }
    };
    trySignIn(true);
  }

  async function requestPermissions() {
    if (Platform.OS === 'android') {
      const list: any[] = [
        PermissionsAndroid.PERMISSIONS.BLUETOOTH_SCAN,
        PermissionsAndroid.PERMISSIONS.BLUETOOTH_CONNECT,
        PermissionsAndroid.PERMISSIONS.ACCESS_FINE_LOCATION,
      ];
      if (Number(Platform.Version) >= 33) {
        list.push(PermissionsAndroid.PERMISSIONS.POST_NOTIFICATIONS);
      }
      const res: any = await PermissionsAndroid.requestMultiple(list);
      const fine = res[PermissionsAndroid.PERMISSIONS.ACCESS_FINE_LOCATION] === 'granted';
      setGpsErr(
        fine
          ? null
          : 'Precise location is off, so GPS cannot work without internet. Settings > Apps > this app > Permissions > Location > turn on "Use precise location".'
      );
    }
  }

  // ---------- Phone GPS: finder only, refreshed every 5 s ----------
  // High accuracy = real GPS satellites, so it still works with mobile data and Wi-Fi off.
  function onCoords(latitude: number, longitude: number) {
    const c = { latitude, longitude };
    coordsRef.current = c;
    setPhoneCoords(c);
    setGpsErr(null);
  }

  // Three position sources run together, so there is a fix indoors and offline too:
  // 1. the phone's last known position (no internet needed), 2. GPS satellites,
  // 3. network location. A satellite-quality fix wins over coarse ones for 20 s.
  function acceptFix(p: any) {
    const acc: number = p?.coords?.accuracy ?? 9999;
    const t = Date.now();
    if (acc > 30 && t - goodFixAtRef.current < 20000) {
      return;
    }
    if (acc <= 30) {
      goodFixAtRef.current = t;
    }
    onCoords(p.coords.latitude, p.coords.longitude);
    setGpsSrc(acc <= 30 ? 'GPS satellites' : `approximate, about ${Math.round(acc)} m`);
  }

  function startWatch() {
    if (watchIdRef.current !== null) {
      return;
    }
    const onErr = (e: any) => {
      if (!coordsRef.current) {
        setGpsErr('GPS: ' + String(e?.message ?? e));
      }
    };
    Geolocation.getCurrentPosition(acceptFix, () => {}, {
      enableHighAccuracy: false,
      timeout: 10000,
      maximumAge: 10 * 60 * 1000,
    });
    watchIdRef.current = Geolocation.watchPosition(acceptFix, onErr, {
      enableHighAccuracy: true,
      distanceFilter: 0,
      interval: 5000,
      fastestInterval: 2000,
    });
    watchId2Ref.current = Geolocation.watchPosition(acceptFix, () => {}, {
      enableHighAccuracy: false,
      distanceFilter: 0,
      interval: 10000,
      fastestInterval: 5000,
    });
  }

  function stopWatch() {
    if (watchIdRef.current !== null) {
      Geolocation.clearWatch(watchIdRef.current);
      watchIdRef.current = null;
    }
    if (watchId2Ref.current !== null) {
      Geolocation.clearWatch(watchId2Ref.current);
      watchId2Ref.current = null;
    }
  }

  // ---------- Battery guard (finder pauses below 20%) ----------
  useEffect(() => {
    if (mode !== 'finder' || !FinderService) {
      setLowBattery(false);
      return;
    }
    const check = () =>
      FinderService.batteryPercent()
        .then(p => setLowBattery(p >= 0 && p < LOW_BATT))
        .catch(() => {});
    check();
    const t = setInterval(check, 60000);
    return () => clearInterval(t);
  }, [mode]);

  // ---------- Owner: which adverts are mine? ----------
  function ownerMatch(id: Uint8Array): 'tag' | 'unsynced' | null {
    const s = secretRef.current;
    if (!s) {
      return null;
    }
    const hex = hexOf(id);
    if (hex === hexOf(unsyncedId(s))) {
      return 'unsynced';
    }
    const cur = Math.floor(Date.now() / SLOT_MS);
    for (let k = -1; k <= 1; k++) {
      if (hexOf(idForSlot(s, cur + k)) === hex) {
        return 'tag';
      }
    }
    return null;
  }

  async function syncTag(deviceId: string) {
    const m = managerRef.current;
    const s = secretRef.current;
    if (!m || !s || syncingRef.current) {
      return;
    }
    syncingRef.current = true;
    setSyncMsg('Syncing tag clock...');
    m.stopDeviceScan();
    try {
      const dev = await m.connectToDevice(deviceId, { timeout: 8000 });
      await dev.discoverAllServicesAndCharacteristics();
      await dev.writeCharacteristicWithResponseForService(
        SYNC_SVC,
        SYNC_CHAR,
        syncPayload(s, Math.floor(Date.now() / 1000))
      );
      setSyncMsg('Tag clock synced');
      await dev.cancelConnection().catch(() => {});
    } catch (e: any) {
      setSyncMsg('Sync failed: ' + String(e?.message ?? e));
    }
    syncingRef.current = false;
    setScanNonce(n => n + 1);
  }

  // ---------- Unknown-tag watch ----------
  function trackUnknown(id: Uint8Array, c: Coords) {
    if (secretRef.current && ownerMatch(id)) {
      return; // my own tag
    }
    const hex = hexOf(id);
    const t = Date.now();
    const m = seenRef.current;
    let e = m.get(hex);
    if (!e) {
      m.set(hex, { t0: t, lat0: c.latitude, lng0: c.longitude, maxM: 0, t1: t, alerted: false });
      if (m.size > 200) {
        m.forEach((v, k) => {
          if (t - v.t1 > 30 * 60000) {
            m.delete(k);
          }
        });
      }
      return;
    }
    e.t1 = t;
    e.maxM = Math.max(e.maxM, distM(e.lat0, e.lng0, c.latitude, c.longitude));
    if (!e.alerted && t - e.t0 >= STALK_MIN_MS && e.maxM >= STALK_MIN_M) {
      e.alerted = true;
      const text =
        `An unknown tag has been near you for ${Math.round((t - e.t0) / 60000)} min ` +
        `while you moved about ${Math.round(e.maxM)} m. It may be travelling with you. ` +
        `Check your bag, car and clothes. Removing its power disables it.`;
      setBanner({ title: 'UNKNOWN TAG NEARBY', text, directions: false });
      Vibration.vibrate([0, 500, 300, 500]);
      FinderService?.alert('Unknown tag travelling with you', text);
    }
  }

  // ---------- Scanning ----------
  useEffect(() => {
    if (loading) {
      return;
    }
    const m = managerRef.current;
    let cancelled = false;
    m?.stopDeviceScan();

    if (mode === 'finder') {
      if (lowBattery) {
        stopWatch();
        FinderService?.stop().catch(() => {});
        setServiceOn(false);
        return;
      }
      requestPermissions().then(() => {
        if (cancelled) {
          return;
        }
        startWatch();
        FinderService?.start()
          .then(() => {
            setServiceOn(true);
            setServiceErr(null);
          })
          .catch((e: any) => setServiceErr(String(e?.message ?? e)));
        m?.startDeviceScan(
          [SCAN_UUID],
          { allowDuplicates: true, scanMode: ScanMode.LowLatency },
          (error, device) => {
            if (error || !device) {
              return;
            }
            const adv = parseAdvert(device.manufacturerData);
            if (!adv) {
              return;
            }
            const c = coordsRef.current;
            if (c) {
              trackUnknown(adv.id, c);
            }
            if (adv.synced) {
              setLastHeard(Date.now());
              upload(adv.id, device.rssi ?? 0);
            }
          }
        );
      });
    } else {
      stopWatch();
      FinderService?.stop().catch(() => {});
      setServiceOn(false);
      if (secretHex) {
        requestPermissions().then(() => {
          if (cancelled) {
            return;
          }
          m?.startDeviceScan(
            [SCAN_UUID],
            { allowDuplicates: true, scanMode: ScanMode.LowLatency },
            (error, device) => {
              if (error || !device) {
                return;
              }
              const adv = parseAdvert(device.manufacturerData);
              if (!adv) {
                return;
              }
              const kind = ownerMatch(adv.id);
              if (!kind) {
                return;
              }
              lastDeviceRef.current = device.id;
              const t = Date.now();
              // every reading goes straight to the close-range finder, no re-render
              pushRssi(device.rssi ?? 0);
              // the rest of the screen only refreshes a few times a second
              if (t - lastUiRef.current > UI_MS) {
                lastUiRef.current = t;
                setNearbyAt(t);
                setNearbyRssi(device.rssi ?? 0);
                setTagSynced(kind === 'tag');
              }
              if (kind === 'unsynced' && t - lastSyncTryRef.current > SYNC_RETRY_MS) {
                lastSyncTryRef.current = t;
                syncTag(device.id);
              }
            }
          );
        });
      }
    }
    return () => {
      cancelled = true;
      m?.stopDeviceScan();
    };
  }, [mode, secretHex, loading, scanNonce, lowBattery]);

  // ---------- Finder: encrypted anonymous upload (store and forward) ----------
  // Offline, the Firebase SDK holds one write per tag slot on the phone and sends it when
  // any connection returns. While that write waits we only remember the newest reading, so
  // a long offline spell turns into one or two writes instead of hundreds.
  function upload(id: Uint8Array, rssi: number) {
    const c = coordsRef.current;
    if (!c || !authReadyRef.current) {
      return;
    }
    const docId = docIdOf(id);
    latestRef.current.set(docId, { id, c, rssi, t: Date.now() });
    flush(docId);
    addPoint(id, c, rssi, Date.now());
  }

  async function flush(docId: string) {
    if (inflightRef.current.has(docId)) {
      return; // a write is already waiting for the server
    }
    const item = latestRef.current.get(docId);
    if (!item) {
      return;
    }
    const now = Date.now();
    if (now - (lastUpRef.current[docId] ?? 0) < UPLOAD_MS) {
      return; // too soon; the next advert triggers another try
    }
    lastUpRef.current[docId] = now;
    latestRef.current.delete(docId);
    inflightRef.current.add(docId);
    setPending(inflightRef.current.size);
    try {
      const enc = encryptReport(item.id, item.c.latitude, item.c.longitude, item.rssi, item.t);
      await setDoc(doc(getFirestore(), 'reports', docId), {
        ct: enc.ct,
        n: enc.n,
        ts: serverTimestamp(),
        exp: Timestamp.fromMillis(now + REPORT_TTL_MS),
        ...(PLAIN_DEBUG ? { lat: item.c.latitude, lng: item.c.longitude } : {}),
      });
      setUploads(n => n + 1);
      setLastUpload(Date.now());
      setUploadErr(null);
    } catch (e: any) {
      setUploadErr(String(e?.message ?? e));
      if (!latestRef.current.has(docId)) {
        latestRef.current.set(docId, item); // keep it for another try
      }
    } finally {
      inflightRef.current.delete(docId);
      setPending(inflightRef.current.size);
      if (latestRef.current.has(docId)) {
        setTimeout(() => flush(docId), UPLOAD_MS);
      }
    }
  }

  // Route points: every few seconds, or after moving, the finder adds one small encrypted point
  // under the tag's slot. Each point is its own document, so none overwrites another. Offline,
  // the SDK keeps them on the phone and sends the whole batch when a connection returns.
  function addPoint(id: Uint8Array, c: Coords, rssi: number, t: number) {
    const docId = docIdOf(id);
    const last = lastPtRef.current[docId];
    if (
      last &&
      t - last.t < POINT_MS &&
      distM(last.lat, last.lng, c.latitude, c.longitude) < POINT_M
    ) {
      return;
    }
    if (pendingPtsRef.current >= MAX_PENDING_PTS) {
      return;
    }
    lastPtRef.current[docId] = { t, lat: c.latitude, lng: c.longitude };
    pendingPtsRef.current += 1;
    setPendingPts(pendingPtsRef.current);
    const enc = encryptReport(id, c.latitude, c.longitude, rssi, t);
    addDoc(collection(getFirestore(), 'reports', docId, 'pts'), {
      ct: enc.ct,
      n: enc.n,
      ts: serverTimestamp(),
      exp: Timestamp.fromMillis(t + REPORT_TTL_MS),
      ...(PLAIN_DEBUG ? { lat: c.latitude, lng: c.longitude } : {}),
    })
      .then(() => {
        setUploads(n => n + 1);
        setLastUpload(Date.now());
        setUploadErr(null);
      })
      .catch((e: any) => setUploadErr(String(e?.message ?? e)))
      .finally(() => {
        pendingPtsRef.current = Math.max(0, pendingPtsRef.current - 1);
        setPendingPts(pendingPtsRef.current);
      });
  }

  // ---------- Owner: read and decrypt ----------
  function refreshPoints() {
    const cutoff = Date.now() - 24 * 3600 * 1000;
    setPoints(
      Array.from(pointsRef.current.values())
        .filter(p => p.ts > cutoff)
        .sort((a, b) => a.ts - b.ts)
    );
  }

  function handleReport(snap: any, id: Uint8Array) {
    const d = snap.data();
    if (!d || !d.ct || !d.n) {
      return;
    }
    const p = decryptReport(id, d.ct, d.n);
    if (!p) {
      return;
    }
    const ts = p.seen ?? (d.ts ? d.ts.toMillis() : Date.now());
    pointsRef.current.set(snap.id, { latitude: p.latitude, longitude: p.longitude, ts });
    refreshPoints();

    if (stolenRef.current && !snap.metadata.hasPendingWrites && ts > armedAtRef.current) {
      armedAtRef.current = ts;
      setBanner({
        title: 'TAG SIGHTED',
        text: `Your tag was just seen at ${p.latitude.toFixed(5)}, ${p.longitude.toFixed(5)}`,
        directions: true,
      });
      Vibration.vibrate([0, 500, 300, 500, 300, 500]);
    }
  }

  const slotNow = Math.floor(now / SLOT_MS);

  // route points found in one slot's collection; returns how many were new
  function ingestPts(qs: any, id: Uint8Array, dId: string): number {
    let added = 0;
    qs.docs.forEach((d: any) => {
      const key = dId + '/' + d.id;
      if (pointsRef.current.has(key)) {
        return;
      }
      const data = d.data();
      if (!data || !data.ct || !data.n) {
        return;
      }
      const p = decryptReport(id, data.ct, data.n);
      if (!p) {
        return;
      }
      pointsRef.current.set(key, {
        latitude: p.latitude,
        longitude: p.longitude,
        ts: p.seen ?? (data.ts ? data.ts.toMillis() : Date.now()),
      });
      added += 1;
    });
    return added;
  }

  // draw the route from its original position to the latest one
  function startReplay() {
    const cutoff = Date.now() - 24 * 3600 * 1000;
    const pts = Array.from(pointsRef.current.values())
      .filter(p => p.ts > cutoff)
      .sort((a, b) => a.ts - b.ts);
    if (pts.length < 2) {
      return;
    }
    setFollowing(false);
    setReplayPts(pts.map(p => [p.latitude, p.longitude, p.ts]));
    setReplayPct(0);
    setReplayKey(k => k + 1);
  }

  // several new points at once = a queued batch has just reached the cloud: replay the route
  function noteNewPoints(n: number) {
    newCountRef.current += n;
    if (burstTimerRef.current) {
      clearTimeout(burstTimerRef.current);
    }
    burstTimerRef.current = setTimeout(() => {
      const c = newCountRef.current;
      newCountRef.current = 0;
      if (c >= 3) {
        startReplay();
      }
    }, 2500);
  }

  useEffect(() => {
    if (mode !== 'owner' || !secretHex || !authReady) {
      return;
    }
    const s = hexToBytes(secretHex);
    const unsubs: (() => void)[] = [];
    [-1, 0, 1].forEach(k => {
      const id = idForSlot(s, slotNow + k);
      const dId = docIdOf(id);
      unsubs.push(
        onSnapshot(
          doc(getFirestore(), 'reports', dId),
          (snap: any) => handleReport(snap, id),
          (err: any) => console.error('report listener', err)
        )
      );
      let first = true; // the first snapshot is the existing history, not a new batch
      unsubs.push(
        onSnapshot(
          collection(getFirestore(), 'reports', dId, 'pts'),
          (qs: any) => {
            const added = ingestPts(qs, id, dId);
            if (added > 0) {
              refreshPoints();
              if (!first) {
                noteNewPoints(added);
              }
            }
            first = false;
          },
          (err: any) => console.error('route listener', err)
        )
      );
    });
    return () => unsubs.forEach(u => u());
  }, [mode, secretHex, slotNow, authReady]);

  // ---------- Hand-off: map when far, close finding when near ----------
  useEffect(() => {
    if (mode !== 'owner' || nearbyRssi === null || nearbyAt === null) {
      return;
    }
    smoothRef.current =
      smoothRef.current === null ? nearbyRssi : 0.7 * smoothRef.current + 0.3 * nearbyRssi;
    const sm = smoothRef.current;
    const suppressed = Date.now() - dismissedAtRef.current < 30000;

    if (!closeMode && !suppressed && sm > CLOSE_ON) {
      hitsRef.current += 1;
      if (hitsRef.current >= 3) {
        setCloseMode(true);
      }
    } else if (sm <= CLOSE_ON) {
      hitsRef.current = 0;
    }
    if (closeMode && !manualClose && sm < CLOSE_OFF) {
      setCloseMode(false);
    }
  }, [nearbyAt]);

  // signal lost for 8 s: go back to the map
  useEffect(() => {
    if (closeMode && !manualClose && nearbyAt !== null && now - nearbyAt > 8000) {
      setCloseMode(false);
      smoothRef.current = null;
      hitsRef.current = 0;
    }
  }, [now]);

  async function searchDay() {
    const s = secretRef.current;
    if (!s || !authReadyRef.current) {
      return;
    }
    setSearching(true);
    const cur = Math.floor(Date.now() / SLOT_MS);
    const jobs: Promise<void>[] = [];
    for (let k = -96; k <= 1; k++) {
      const id = idForSlot(s, cur + k);
      jobs.push(
        getDoc(doc(getFirestore(), 'reports', docIdOf(id)))
          .then((sn: any) => {
            const d = sn.data();
            if (d && d.ct && d.n) {
              const p = decryptReport(id, d.ct, d.n);
              if (p) {
                pointsRef.current.set(sn.id, {
                  latitude: p.latitude,
                  longitude: p.longitude,
                  ts: p.seen ?? (d.ts ? d.ts.toMillis() : Date.now()),
                });
              }
            }
          })
          .catch(() => {})
      );
      jobs.push(
        getDocs(collection(getFirestore(), 'reports', docIdOf(id), 'pts'))
          .then((qs: any) => {
            ingestPts(qs, id, docIdOf(id));
          })
          .catch(() => {})
      );
    }
    await Promise.all(jobs);
    refreshPoints();
    setSearching(false);
  }

  // ---------- Actions ----------
  async function switchMode(next: Mode) {
    setMode(next);
    setCloseMode(false);
    setManualClose(false);
    await AsyncStorage.setItem('mode', next);
  }

  async function saveSecret() {
    const h = secretInput.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(h)) {
      setSecretErr('Secret must be exactly 64 hex characters');
      return;
    }
    setSecretErr(null);
    await AsyncStorage.setItem('secret_hex', h);
    secretRef.current = hexToBytes(h);
    pointsRef.current = new Map();
    setPoints([]);
    setSecretHex(h);
    setSecretInput('');
  }

  async function removeSecret() {
    await AsyncStorage.removeItem('secret_hex');
    secretRef.current = null;
    pointsRef.current = new Map();
    setPoints([]);
    setSecretHex(null);
    setNearbyAt(null);
    setTagSynced(null);
    setStolen(false);
    stolenRef.current = false;
    setCloseMode(false);
    setManualClose(false);
  }

  function toggleStolen() {
    const next = !stolen;
    stolenRef.current = next;
    setStolen(next);
    armedAtRef.current = Date.now();
    if (!next) {
      Vibration.cancel();
      setBanner(null);
    }
  }

  function manualSync() {
    if (lastDeviceRef.current) {
      syncTag(lastDeviceRef.current);
    } else {
      setSyncMsg('Bring the tag close first, then try again');
    }
  }

  const latest = points.length ? points[points.length - 1] : null;
  const tagLocation: Coords | null = latest
    ? { latitude: latest.latitude, longitude: latest.longitude }
    : null;

  function openMaps() {
    if (tagLocation) {
      Linking.openURL(
        `https://www.google.com/maps/search/?api=1&query=${tagLocation.latitude},${tagLocation.longitude}`
      );
    }
  }

  function openDirections() {
    if (tagLocation) {
      Linking.openURL(
        `https://www.google.com/maps/dir/?api=1&destination=${tagLocation.latitude},${tagLocation.longitude}&travelmode=walking`
      );
    }
  }

  // ---------- Render ----------
  if (loading) {
    return (
      <SafeAreaView style={styles.center}>
        <ActivityIndicator size="large" color="#2196F3" />
      </SafeAreaView>
    );
  }

  const nearby = nearbyAt !== null && now - nearbyAt < 15000;
  const locAgo = latest ? Math.max(0, Math.floor((now - latest.ts) / 1000)) : null;

  return (
    <SafeAreaView style={styles.screen}>
      <StatusBar barStyle="light-content" />

      <View style={[styles.header, { paddingTop: TOP_PAD + 12 }]}>
        <Text style={styles.headerTitle}>
          Find My <Text style={styles.headerAccent}>Tag</Text>
        </Text>
        <Text style={styles.headerSubtitle}>
          {mode === 'owner'
            ? secretHex
              ? closeMode
                ? 'Tag is close - follow the arrow'
                : latest
                ? `Last seen ${agoText(locAgo as number)} via the cloud`
                : 'Waiting for the first sighting...'
              : 'Enter your tag secret to start'
            : lowBattery
            ? 'Finder paused: battery below 20%'
            : 'Finder mode: helping locate tags nearby'}
        </Text>
      </View>

      <ScrollView
        scrollEnabled={scrollEnabled}
        contentContainerStyle={styles.body}
        showsVerticalScrollIndicator={false}
      >
        <View style={styles.row}>
          <TouchableOpacity
            style={[styles.modeBtn, mode === 'owner' && styles.modeBtnOn]}
            onPress={() => switchMode('owner')}
          >
            <Text style={styles.modeText}>Owner</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[styles.modeBtn, mode === 'finder' && styles.modeBtnOn]}
            onPress={() => switchMode('finder')}
          >
            <Text style={styles.modeText}>Finder</Text>
          </TouchableOpacity>
        </View>

        {secErr && <Text style={styles.err}>{secErr}</Text>}

        {mode === 'finder' ? (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Finder mode</Text>
            <Text style={styles.cardLine}>
              Runs as a foreground service, so it keeps listening with the screen off. When this
              phone hears a tag it uploads an encrypted position under an anonymous, rotating ID. It
              never learns whose tag it was, and no account or identity is sent.
            </Text>
            <Text style={styles.label}>Background service</Text>
            <Text style={styles.value}>
              {!FinderService
                ? 'Not linked (check MainApplication.kt)'
                : lowBattery
                ? 'Paused (low battery)'
                : serviceOn
                ? 'Running'
                : 'Starting...'}
            </Text>
            {serviceErr && <Text style={styles.err}>{serviceErr}</Text>}
            <Text style={styles.label}>Sign-in</Text>
            <Text style={styles.value}>{authReady ? 'Anonymous, ready' : 'Signing in...'}</Text>
            <Text style={styles.label}>This phone's position</Text>
            <Text style={styles.value}>
              {phoneCoords
                ? `${phoneCoords.latitude.toFixed(6)}, ${phoneCoords.longitude.toFixed(6)}`
                : 'Waiting for a position fix...'}
            </Text>
            {phoneCoords && gpsSrc && <Text style={styles.sub}>Source: {gpsSrc}</Text>}
            {gpsErr && <Text style={styles.err}>{gpsErr}</Text>}
            <Text style={styles.label}>Tag heard</Text>
            <Text style={styles.value}>
              {lastHeard ? agoText(Math.floor((now - lastHeard) / 1000)) : 'No tag nearby yet'}
            </Text>
            <Text style={styles.label}>Uploads</Text>
            <Text style={styles.value}>
              {uploads}
              {lastUpload ? `  (last ${agoText(Math.floor((now - lastUpload) / 1000))})` : ''}
            </Text>
            <Text style={styles.label}>Waiting to send (no internet)</Text>
            <Text style={styles.value}>{pending + pendingPts}</Text>
            {uploadErr && <Text style={styles.err}>Upload failed: {uploadErr}</Text>}
            <Text style={styles.sub}>
              Unknown-tag watch is on: you'll be warned if a tag that isn't yours stays with you.
            </Text>
          </View>
        ) : !secretHex ? (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Add your tag</Text>
            <Text style={styles.cardLine}>
              Paste the 64-character secret you flashed into the tag. It stays on this phone and is
              never uploaded.
            </Text>
            <TextInput
              style={styles.input}
              value={secretInput}
              onChangeText={setSecretInput}
              placeholder="64 hex characters"
              placeholderTextColor="#666"
              autoCapitalize="none"
              autoCorrect={false}
            />
            {secretErr && <Text style={styles.err}>{secretErr}</Text>}
            <TouchableOpacity style={styles.primary} onPress={saveSecret}>
              <Text style={styles.primaryText}>Save secret</Text>
            </TouchableOpacity>
          </View>
        ) : (
          <>
            <View style={styles.card}>
              <View style={styles.rowBetween}>
                <Text style={styles.cardTitle}>My Tag</Text>
                <Text style={[styles.badge, { color: nearby ? '#4CAF50' : '#999' }]}>
                  {nearby ? `NEARBY  ${nearbyRssi} dBm` : 'NOT NEARBY'}
                </Text>
              </View>
              <Text style={styles.label}>Tag clock</Text>
              <Text style={styles.value}>
                {tagSynced === null
                  ? 'Bring the tag close'
                  : tagSynced
                  ? 'Synced'
                  : 'Needs sync (syncing automatically)'}
              </Text>
              {syncMsg && <Text style={styles.sub}>{syncMsg}</Text>}
              <Text style={styles.label}>Last known position (decrypted on this phone)</Text>
              <Text style={styles.value}>
                {latest
                  ? `${latest.latitude.toFixed(6)}, ${latest.longitude.toFixed(6)}`
                  : 'No sightings yet'}
              </Text>
              {latest && <Text style={styles.sub}>Seen {agoText(locAgo as number)}</Text>}
              <View style={styles.row}>
                <TouchableOpacity style={styles.smallBtn} onPress={manualSync}>
                  <Text style={styles.smallBtnText}>Sync tag clock</Text>
                </TouchableOpacity>
                <TouchableOpacity style={styles.smallBtn} onPress={searchDay}>
                  <Text style={styles.smallBtnText}>
                    {searching ? 'Searching...' : 'Search last 24 h'}
                  </Text>
                </TouchableOpacity>
              </View>
            </View>

            {closeMode ? (
              <ProximityFinder
                rssi={nearbyRssi}
                heardAt={nearbyAt}
                name="My Tag"
                onBack={() => {
                  dismissedAtRef.current = Date.now();
                  hitsRef.current = 0;
                  setCloseMode(false);
                  setManualClose(false);
                }}
              />
            ) : (
              <TouchableOpacity
                style={[styles.findNearBtn, !nearby && { opacity: 0.5 }]}
                disabled={!nearby}
                onPress={() => {
                  setManualClose(true);
                  setCloseMode(true);
                }}
              >
                <Text style={styles.primaryText}>
                  {nearby ? 'Find nearby (arrow + vibration)' : 'Find nearby (tag not in range)'}
                </Text>
              </TouchableOpacity>
            )}

            <TouchableOpacity
              style={[styles.stolenBtn, stolen && styles.stolenOn]}
              onPress={toggleStolen}
            >
              <Text style={styles.primaryText}>
                {stolen ? 'Stolen mode ON - tap to stop' : 'Report tag as stolen'}
              </Text>
            </TouchableOpacity>

            {!closeMode && (
              <>
                <View style={styles.sectionHeader}>
                  <Text style={styles.sectionTitle}>Location Map</Text>
                  {!following && (
                    <TouchableOpacity onPress={() => setFollowing(true)}>
                      <Text style={styles.link}>Follow tag</Text>
                    </TouchableOpacity>
                  )}
                </View>
                <View
                  style={styles.mapCard}
                  onTouchStart={() => setScrollEnabled(false)}
                  onTouchEnd={() => setScrollEnabled(true)}
                  onTouchCancel={() => setScrollEnabled(true)}
                >
                  <LeafletMap
                    tag={tagLocation}
                    trail={points}
                    following={following}
                    onPan={() => setFollowing(false)}
                    replayKey={replayKey}
                    replayPts={replayPts}
                    onProgress={pct => setReplayPct(pct)}
                  />
                  {!tagLocation && (
                    <View style={styles.mapOverlay} pointerEvents="none">
                      <Text style={styles.mapOverlayText}>Waiting for a sighting...</Text>
                    </View>
                  )}
                </View>

                <View style={styles.row}>
                  <TouchableOpacity
                    style={[styles.smallBtn, points.length < 2 && { opacity: 0.4 }]}
                    disabled={points.length < 2 || replayPct !== null}
                    onPress={startReplay}
                  >
                    <Text style={styles.smallBtnText}>
                      {replayPct !== null ? `Replaying route ${replayPct}%` : 'Replay route'}
                    </Text>
                  </TouchableOpacity>
                </View>
                {replayPct !== null && (
                  <View style={styles.progressTrack}>
                    <View style={[styles.progressFill, { width: `${replayPct}%` }]} />
                  </View>
                )}
                {points.length >= 2 && (
                  <Text style={styles.sub}>
                    Route: {points.length} points, {fmtTime(points[0].ts)} to{' '}
                    {fmtTime(points[points.length - 1].ts)}. Green = original position.
                  </Text>
                )}

                <View style={styles.row}>
                  <TouchableOpacity
                    style={[styles.greenBtn, !tagLocation && { opacity: 0.4 }]}
                    disabled={!tagLocation}
                    onPress={openMaps}
                  >
                    <Text style={styles.primaryText}>Open in Maps</Text>
                  </TouchableOpacity>
                  <TouchableOpacity
                    style={[styles.greenBtn, !tagLocation && { opacity: 0.4 }]}
                    disabled={!tagLocation}
                    onPress={openDirections}
                  >
                    <Text style={styles.primaryText}>Directions</Text>
                  </TouchableOpacity>
                </View>
              </>
            )}

            <TouchableOpacity style={styles.unpair} onPress={removeSecret}>
              <Text style={styles.unpairText}>Remove tag</Text>
            </TouchableOpacity>
          </>
        )}
      </ScrollView>

      {banner && (
        <View style={styles.alertBar}>
          <Text style={styles.alertTitle}>{banner.title}</Text>
          <Text style={styles.alertMsg}>{banner.text}</Text>
          <View style={styles.row}>
            {banner.directions && (
              <TouchableOpacity style={styles.alertBtn} onPress={openDirections}>
                <Text style={styles.alertBtnText}>Directions</Text>
              </TouchableOpacity>
            )}
            <TouchableOpacity
              style={styles.alertBtn}
              onPress={() => {
                Vibration.cancel();
                setBanner(null);
              }}
            >
              <Text style={styles.alertBtnText}>Dismiss</Text>
            </TouchableOpacity>
          </View>
        </View>
      )}
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1, backgroundColor: '#000' },
  center: { flex: 1, justifyContent: 'center', alignItems: 'center', backgroundColor: '#000' },
  body: { padding: 16, paddingBottom: 160 },
  web: { flex: 1, backgroundColor: '#111' },

  header: {
    backgroundColor: '#0D47A1',
    paddingHorizontal: 18,
    paddingBottom: 18,
    borderBottomLeftRadius: 24,
    borderBottomRightRadius: 24,
  },
  headerTitle: { fontSize: 34, fontWeight: '900', color: '#FFFFFF', letterSpacing: 0.5 },
  headerAccent: { color: '#FFD54F' },
  headerSubtitle: { color: '#BBDEFB', fontSize: 14, marginTop: 6 },

  row: { flexDirection: 'row', justifyContent: 'space-between', marginTop: 10 },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' },
  modeBtn: {
    flex: 1,
    marginHorizontal: 4,
    paddingVertical: 12,
    borderRadius: 12,
    alignItems: 'center',
    borderWidth: 1,
    borderColor: '#444',
  },
  modeBtnOn: { backgroundColor: '#1565C0', borderColor: '#1565C0' },
  modeText: { color: '#fff', fontWeight: '700' },

  card: {
    marginTop: 14,
    padding: 14,
    backgroundColor: '#161616',
    borderRadius: 14,
    borderWidth: 1,
    borderColor: '#2a2a2a',
  },
  cardTitle: { color: '#fff', fontWeight: '700', fontSize: 18 },
  cardLine: { color: '#bbb', fontSize: 13, lineHeight: 18, marginTop: 6 },
  label: { color: '#777', fontSize: 12, marginTop: 12 },
  value: { color: '#fff', fontSize: 16, fontWeight: '600', marginTop: 2 },
  sub: { color: '#aaa', fontSize: 13, marginTop: 8 },
  badge: { fontSize: 11, fontWeight: '800' },
  err: { color: '#FF8A80', marginTop: 10, fontSize: 12 },
  input: {
    marginTop: 12,
    borderWidth: 1,
    borderColor: '#444',
    borderRadius: 10,
    color: '#fff',
    paddingHorizontal: 12,
    paddingVertical: 10,
  },

  primary: {
    marginTop: 14,
    backgroundColor: '#2196F3',
    paddingVertical: 14,
    borderRadius: 12,
    alignItems: 'center',
  },
  primaryText: { color: '#fff', fontWeight: '700', fontSize: 15 },
  findNearBtn: {
    marginTop: 14,
    backgroundColor: '#1565C0',
    paddingVertical: 14,
    borderRadius: 12,
    alignItems: 'center',
  },
  smallBtn: {
    flex: 1,
    marginHorizontal: 4,
    paddingVertical: 10,
    borderRadius: 10,
    alignItems: 'center',
    borderWidth: 1,
    borderColor: '#2196F3',
  },
  smallBtnText: { color: '#2196F3', fontWeight: '600', fontSize: 13 },
  progressTrack: {
    height: 6,
    borderRadius: 3,
    backgroundColor: '#2a2a2a',
    marginTop: 10,
    marginHorizontal: 4,
    overflow: 'hidden',
  },
  progressFill: { height: 6, backgroundColor: '#FFB300' },
  link: { color: '#2196F3', fontWeight: '600' },

  stolenBtn: {
    marginTop: 14,
    backgroundColor: '#B71C1C',
    paddingVertical: 14,
    borderRadius: 12,
    alignItems: 'center',
  },
  stolenOn: { backgroundColor: '#E65100' },

  sectionHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginTop: 18,
    paddingVertical: 6,
  },
  sectionTitle: { fontSize: 18, fontWeight: '700', color: '#fff' },
  mapCard: {
    height: 280,
    borderRadius: 16,
    overflow: 'hidden',
    backgroundColor: '#1a1a1a',
    borderWidth: 1,
    borderColor: '#2a2a2a',
  },
  mapOverlay: {
    position: 'absolute',
    top: 0,
    left: 0,
    right: 0,
    bottom: 0,
    backgroundColor: 'rgba(0,0,0,0.5)',
    justifyContent: 'center',
    alignItems: 'center',
  },
  mapOverlayText: { color: '#fff', fontWeight: '600' },
  greenBtn: {
    flex: 1,
    marginHorizontal: 4,
    backgroundColor: '#1B5E20',
    paddingVertical: 13,
    borderRadius: 12,
    alignItems: 'center',
  },
  unpair: { marginTop: 18, alignItems: 'center', paddingVertical: 8 },
  unpairText: { color: '#888' },

  alertBar: {
    position: 'absolute',
    left: 12,
    right: 12,
    bottom: 16,
    backgroundColor: '#B71C1C',
    borderRadius: 16,
    padding: 16,
  },
  alertTitle: { color: '#fff', fontWeight: '900', fontSize: 18 },
  alertMsg: { color: '#FFEBEE', marginTop: 4 },
  alertBtn: {
    flex: 1,
    marginHorizontal: 4,
    backgroundColor: 'rgba(0,0,0,0.35)',
    paddingVertical: 11,
    borderRadius: 10,
    alignItems: 'center',
  },
  alertBtnText: { color: '#fff', fontWeight: '700' },
});