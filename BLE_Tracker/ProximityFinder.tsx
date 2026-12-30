import React, { useEffect, useRef, useState } from 'react';
import {
  View,
  Text,
  StyleSheet,
  Vibration,
  NativeModules,
  NativeEventEmitter,
  TouchableOpacity,
} from 'react-native';
import AsyncStorage from '@react-native-async-storage/async-storage';

// ---------------------------------------------------------------------------
// Signal bus. App.tsx calls pushRssi() for every advert it hears, so the
// screen is not re-rendered for each reading.
// ---------------------------------------------------------------------------
type Listener = (rssi: number) => void;
const listeners = new Set<Listener>();
export function pushRssi(rssi: number) {
  listeners.forEach(l => l(rssi));
}

// ---------------------------------------------------------------------------
// Tuning
// ---------------------------------------------------------------------------
const WIN_MS = 20000; // direction samples older than this are dropped
const HALF_MS = 7000; // a sample counts half as much every 7 s
const MIN_SAMPLES = 6; // readings needed before a direction is tried
const SPREAD_MIN = 25; // degrees of turning (spread of headings) needed
const AMP_MIN = 1.2; // dB of swing between facing and not facing: rough arrow
const AMP_SOLID = 3; // dB of swing: solid arrow
const HOLD_MS = 30000; // keep showing the last good direction this long
const DEFAULT_REF = -55; // RSSI at about 30 cm until you calibrate
const FOUND_ON = -2; // used only before calibration, in the band text
const REF_KEY = 'prox_ref';
const MODEL_KEY = 'prox_model';
const DEF_N = 2.5; // path-loss exponent until you calibrate
// guided calibration: hold the phone at each distance from the tag, as you would use it
const CAL_STEPS = [
  { d: 0.3, label: '30 cm (about a foot)' },
  { d: 1, label: '1 m (about arm and a half)' },
  { d: 2, label: '2 m (about two big steps)' },
];
const ALIGN_DEG = 15; // arrow within this of straight ahead = "walk forward"

const clamp = (x: number, a: number, b: number) => Math.max(a, Math.min(b, x));

// signed difference a - b in (-180, 180]
const angDiff = (a: number, b: number) => ((a - b + 540) % 360) - 180;

function emaAngle(prev: number | null, next: number, alpha: number) {
  if (prev === null) {
    return next;
  }
  return (prev + angDiff(next, prev) * alpha + 360) % 360;
}

function median(v: number[]) {
  const s = [...v].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

// Solve A x = b by Gaussian elimination (small systems only)
function solve(A: number[][], b: number[]): number[] | null {
  const n = b.length;
  const M = A.map((r, i) => [...r, b[i]]);
  for (let c = 0; c < n; c++) {
    let p = c;
    for (let r = c + 1; r < n; r++) {
      if (Math.abs(M[r][c]) > Math.abs(M[p][c])) {
        p = r;
      }
    }
    if (Math.abs(M[p][c]) < 1e-9) {
      return null;
    }
    const tmp = M[c];
    M[c] = M[p];
    M[p] = tmp;
    for (let r = c + 1; r < n; r++) {
      const f = M[r][c] / M[c][c];
      for (let k = c; k <= n; k++) {
        M[r][k] -= f * M[c][k];
      }
    }
  }
  const x: number[] = Array(n).fill(0);
  for (let r = n - 1; r >= 0; r--) {
    let s = M[r][n];
    for (let k = r + 1; k < n; k++) {
      s -= M[r][k] * x[k];
    }
    x[r] = s / M[r][r];
  }
  return x;
}

type Sample = { t: number; h: number; v: number };

// Fit  rssi = A + n * x  with  x = -10*log10(d/0.3), by least squares.
// A = signal at 30 cm, n = how fast the signal falls with distance in this place.
function fitModel(vals: number[]) {
  const xs = CAL_STEPS.map(c => -10 * Math.log10(c.d / 0.3));
  const k = xs.length;
  const mx = xs.reduce((a, b) => a + b, 0) / k;
  const my = vals.reduce((a, b) => a + b, 0) / k;
  let sxx = 0;
  let sxy = 0;
  for (let i = 0; i < k; i++) {
    sxx += (xs[i] - mx) * (xs[i] - mx);
    sxy += (xs[i] - mx) * (vals[i] - my);
  }
  const n = clamp(sxx > 0 ? sxy / sxx : DEF_N, 1.5, 4);
  const A = vals.reduce((a, v, i) => a + (v - n * xs[i]), 0) / k;
  let se = 0;
  for (let i = 0; i < k; i++) {
    const e = vals[i] - (A + n * xs[i]);
    se += e * e;
  }
  return { A: Math.round(A), n, rms: Math.sqrt(se / k) };
}

const distFromRssi = (v: number, A: number, n: number) => 0.3 * Math.pow(10, (A - v) / (10 * n));

function distLabel(d: number) {
  if (d > 6) {
    return 'more than 6 m';
  }
  return d < 1 ? `about ${Math.max(10, Math.round(d * 10) * 10)} cm` : `about ${d.toFixed(1)} m`;
}

function bandFromDist(d: number) {
  if (d <= 0.35) {
    return 'Right here';
  }
  if (d <= 1) {
    return 'Very close';
  }
  if (d <= 2.5) {
    return 'Close';
  }
  if (d <= 6) {
    return 'In the same room';
  }
  return 'Nearby';
}

function bandText(delta: number) {
  if (delta >= FOUND_ON) {
    return 'Right here';
  }
  if (delta >= -8) {
    return 'Very close';
  }
  if (delta >= -16) {
    return 'Close';
  }
  if (delta >= -26) {
    return 'In the same room';
  }
  return 'Nearby';
}

export default function ProximityFinder({
  rssi,
  heardAt,
  name,
  onBack,
}: {
  rssi?: number | null; // fallback feed if App.tsx does not call pushRssi
  heardAt?: number | null;
  name: string;
  onBack: () => void;
}) {
  const [, setTick] = useState(0);
  const [compassOk, setCompassOk] = useState(true);
  const [calMsg, setCalMsg] = useState<string | null>(null);

  const raw = useRef<number[]>([]);
  const fil = useRef<number | null>(null);
  const hist = useRef<{ t: number; v: number }[]>([]);
  const samples = useRef<Sample[]>([]);
  const heading = useRef<number | null>(null);
  const bearing = useRef<number | null>(null);
  const amp = useRef(0);
  const spread = useRef(0);
  const dirOk = useRef(false);
  const lastGood = useRef(0);
  const ref = useRef(DEFAULT_REF);
  const found = useRef(false);
  const foundCnt = useRef(0);
  const lastSample = useRef(0);
  const lastBus = useRef(0);
  const sampleTimes = useRef<number[]>([]);
  const lastVib = useRef(0);
  const aligned = useRef(false);
  const lastLock = useRef(0);
  const cal = useRef<{ step: number; until: number; vals: number[]; res: number[] } | null>(null);
  const model = useRef<{ A: number; n: number; rms: number | null; calibrated: boolean }>({
    A: DEFAULT_REF,
    n: DEF_N,
    rms: null,
    calibrated: false,
  });

  // ----- stored calibration -----
  useEffect(() => {
    AsyncStorage.getItem(MODEL_KEY)
      .then(v => {
        if (v) {
          const m = JSON.parse(v);
          if (typeof m.A === 'number' && typeof m.n === 'number') {
            model.current = { A: m.A, n: m.n, rms: m.rms ?? null, calibrated: true };
            ref.current = m.A;
            return;
          }
        }
        return AsyncStorage.getItem(REF_KEY).then(r => {
          const n = r ? Number(r) : NaN;
          if (!isNaN(n)) {
            ref.current = clamp(n, -85, -30);
            model.current.A = ref.current;
          }
        });
      })
      .catch(() => {});
  }, []);

  // ----- compass (about 20 updates a second from the native module) -----
  useEffect(() => {
    const M = NativeModules.FinderService;
    if (!M || !M.startCompass) {
      setCompassOk(false);
      return;
    }
    M.startCompass();
    const em = new NativeEventEmitter(M);
    const sub = em.addListener('compassHeading', (deg: any) => {
      heading.current = emaAngle(heading.current, Number(deg), 0.5);
    });
    return () => {
      sub.remove();
      M.stopCompass();
    };
  }, []);

  // ----- direction: fit  signal = a + c*cos(heading) + s*sin(heading) + k*time  -----
  // The strongest heading is atan2(s, c). The time term soaks up the change in
  // signal caused by walking, so walking toward the tag does not bend the arrow.
  function fitDirection(now: number) {
    const S = samples.current.filter(p => now - p.t < WIN_MS);
    samples.current = S;
    dirOk.current = false;
    if (S.length < MIN_SAMPLES) {
      spread.current = 0;
      return;
    }
    let sw = 0;
    let sc = 0;
    let ss = 0;
    const A: number[][] = [
      [0, 0, 0, 0],
      [0, 0, 0, 0],
      [0, 0, 0, 0],
      [0, 0, 0, 0],
    ];
    const B = [0, 0, 0, 0];
    S.forEach(p => {
      const w = Math.pow(0.5, (now - p.t) / HALF_MS);
      const th = (p.h * Math.PI) / 180;
      const x = [1, Math.cos(th), Math.sin(th), (p.t - now) / 1000];
      sw += w;
      sc += w * x[1];
      ss += w * x[2];
      for (let i = 0; i < 4; i++) {
        for (let j = 0; j < 4; j++) {
          A[i][j] += w * x[i] * x[j];
        }
        B[i] += w * x[i] * p.v;
      }
    });
    const R = Math.min(0.999999, Math.hypot(sc, ss) / sw);
    spread.current = (Math.sqrt(-2 * Math.log(Math.max(R, 1e-6))) * 180) / Math.PI;

    // light regularisation: with little turning the swing shrinks to zero
    A[1][1] += 0.03 * sw;
    A[2][2] += 0.03 * sw;
    A[3][3] += 0.001 * sw;
    const beta = solve(A, B);
    if (!beta) {
      return;
    }
    amp.current = Math.hypot(beta[1], beta[2]);
    if (spread.current >= SPREAD_MIN && amp.current >= AMP_MIN) {
      const b = ((Math.atan2(beta[2], beta[1]) * 180) / Math.PI + 360) % 360;
      bearing.current = emaAngle(bearing.current, b, 0.4);
      dirOk.current = true;
      lastGood.current = now;
    }
  }

  // ----- one new signal reading -----
  function onSample(value: number) {
    const now = Date.now();
    lastSample.current = now;
    sampleTimes.current.push(now);
    sampleTimes.current = sampleTimes.current.filter(t => now - t < 2000);

    if (cal.current && cal.current.until > 0 && now <= cal.current.until) {
      cal.current.vals.push(value);
    }

    raw.current.push(value);
    if (raw.current.length > 5) {
      raw.current.shift();
    }

    // distance signal: median of 5, then a light average
    const m5 = median(raw.current);
    fil.current = fil.current === null ? m5 : fil.current + 0.5 * (m5 - fil.current);
    const f = fil.current;

    hist.current.push({ t: now, v: f });
    hist.current = hist.current.filter(h => now - h.t < 4000);

    // "right here" with hysteresis, needs 3 readings in a row
    const delta = f - ref.current;
    const nExp = model.current.n;
    const onDb = -10 * nExp * Math.log10(0.35 / 0.3); // about a foot
    const offDb = -10 * nExp * Math.log10(0.6 / 0.3); // about 60 cm
    if (!found.current) {
      if (delta >= onDb) {
        foundCnt.current += 1;
        if (foundCnt.current >= 3) {
          found.current = true;
        }
      } else {
        foundCnt.current = 0;
      }
    } else if (delta < offDb) {
      found.current = false;
      foundCnt.current = 0;
    }

    // direction signal: median of 3 (fast, little lag while you turn)
    const h = heading.current;
    if (h !== null) {
      const m3 = median(raw.current.slice(-3));
      samples.current.push({ t: now, h, v: m3 });
      if (samples.current.length > 220) {
        samples.current.shift();
      }
      fitDirection(now);
    }
  }

  // ----- feeds -----
  useEffect(() => {
    const l: Listener = v => {
      lastBus.current = Date.now();
      onSample(v);
    };
    listeners.add(l);
    return () => {
      listeners.delete(l);
    };
  }, []);

  // fallback: use the props only if the bus has been silent
  useEffect(() => {
    if (rssi !== null && rssi !== undefined && heardAt && Date.now() - lastBus.current > 2000) {
      onSample(rssi);
    }
  }, [heardAt]);

  // what the screen should show right now (also used for the lock-on buzz)
  function viewState(now: number) {
    const live = fil.current !== null && now - lastSample.current < 2500;
    const holding = now - lastGood.current < HOLD_MS && bearing.current !== null;
    const showArrow =
      live && !found.current && compassOk && heading.current !== null && (dirOk.current || holding);
    const rel = showArrow ? angDiff(bearing.current as number, heading.current as number) : 0;
    const solid = dirOk.current && amp.current >= AMP_SOLID;
    return { live, showArrow, rel, solid };
  }

  // ----- vibration: faster and stronger as it gets closer -----
  useEffect(() => {
    const t = setInterval(() => {
      const now = Date.now();
      if (fil.current === null || now - lastSample.current > 2500) {
        return;
      }
      if (found.current) {
        if (now - lastVib.current >= 450) {
          Vibration.vibrate(350);
          lastVib.current = now;
        }
        return;
      }
      const k = clamp((fil.current - ref.current + 40) / 40, 0, 1);
      const interval = 1100 - 950 * k;
      if (now - lastVib.current >= interval) {
        Vibration.vibrate(Math.round(25 + 60 * k));
        lastVib.current = now;
      }
    }, 100);
    return () => {
      clearInterval(t);
      Vibration.cancel();
    };
  }, []);

  // ----- screen refresh and calibration timer -----
  useEffect(() => {
    const t = setInterval(() => {
      const c = cal.current;
      if (c && c.until > 0 && Date.now() > c.until) {
        if (c.vals.length >= 6) {
          c.res.push(median(c.vals));
          c.vals = [];
          c.until = 0;
          c.step += 1;
          if (c.step >= CAL_STEPS.length) {
            const m = fitModel(c.res);
            model.current = { A: m.A, n: m.n, rms: m.rms, calibrated: true };
            ref.current = clamp(m.A, -85, -30);
            AsyncStorage.setItem(MODEL_KEY, JSON.stringify(model.current)).catch(() => {});
            found.current = false;
            foundCnt.current = 0;
            cal.current = null;
            setCalMsg(
              `Saved: ${m.A} dBm at 30 cm, falls off at n = ${m.n.toFixed(1)}` +
                (m.rms > 3 ? '. The readings were noisy: repeat away from walls and metal.' : '.')
            );
          } else {
            setCalMsg(`Done. Now hold the phone ${CAL_STEPS[c.step].label} from the tag and tap Record.`);
          }
        } else {
          c.until = 0;
          c.vals = [];
          setCalMsg('Too few readings. Check the tag is on and in range, then tap Record again.');
        }
      }
      // short double buzz when the arrow swings onto straight ahead
      const st = viewState(Date.now());
      if (st.showArrow && Math.abs(st.rel) <= ALIGN_DEG) {
        if (!aligned.current) {
          aligned.current = true;
          const t = Date.now();
          if (t - lastLock.current > 1500) {
            Vibration.vibrate([0, 40, 70, 40]);
            lastLock.current = t;
            lastVib.current = t;
          }
        }
      } else if (!st.showArrow || Math.abs(st.rel) > ALIGN_DEG + 8) {
        aligned.current = false;
      }
      setTick(n => n + 1);
    }, 50);
    return () => clearInterval(t);
  }, []);

  function startCalibration() {
    cal.current = { step: 0, until: 0, vals: [], res: [] };
    setCalMsg(`Hold the phone ${CAL_STEPS[0].label} from the tag, the way you will use it, and tap Record.`);
  }

  function recordStep() {
    if (cal.current && cal.current.until === 0) {
      cal.current.vals = [];
      cal.current.until = Date.now() + 5000;
      setCalMsg('Recording for 5 seconds... hold the phone still.');
    }
  }

  function cancelCalibration() {
    cal.current = null;
    setCalMsg('Calibration cancelled.');
  }

  // ----- what to draw -----
  const now = Date.now();
  const v = viewState(now);
  const delta = v.live ? (fil.current as number) - ref.current : -99;
  const dEst =
    v.live && model.current.calibrated
      ? distFromRssi(fil.current as number, model.current.A, model.current.n)
      : null;
  const rate = sampleTimes.current.filter(t => now - t < 2000).length / 2;
  const turnPct = Math.round(clamp(spread.current / SPREAD_MIN, 0, 1) * 100);
  const isAligned = v.showArrow && Math.abs(v.rel) <= ALIGN_DEG;
  const accent = isAligned ? '#4CAF50' : '#FFB300';
  // uncertainty: a weak swing in signal means a wide cone, a strong one a narrow cone
  const half = v.showArrow ? clamp(60 / Math.max(amp.current, 1), 8, 60) : 0;

  let instruction = '';
  if (v.showArrow) {
    if (isAligned) {
      instruction = 'Walk straight ahead';
    } else if (Math.abs(v.rel) >= 150) {
      instruction = 'Turn around';
    } else if (v.rel > 0) {
      instruction = `Turn right ${Math.round(v.rel)}°`;
    } else {
      instruction = `Turn left ${Math.round(-v.rel)}°`;
    }
  }

  let trend = '';
  if (v.live) {
    const past = hist.current.filter(h => now - h.t > 1500 && now - h.t < 2800);
    const recent = hist.current.filter(h => now - h.t < 700);
    if (past.length && recent.length) {
      const d =
        recent.reduce((a, b) => a + b.v, 0) / recent.length -
        past.reduce((a, b) => a + b.v, 0) / past.length;
      trend = d > 2 ? 'Getting warmer' : d < -2 ? 'Getting colder' : '';
    }
  }

  let hint = '';
  if (v.live && !found.current) {
    if (!compassOk) {
      hint = 'No compass on this phone. Walk and use the vibration.';
    } else if (!v.showArrow) {
      hint = `Turn your whole body slowly, phone at chest height (${turnPct}%)`;
    } else if (delta < -25) {
      hint = 'Signal is weak, so the arrow is rough. It sharpens as you get closer.';
    } else if (!v.solid) {
      hint = 'Keep turning slowly to sharpen the direction.';
    }
  }

  return (
    <View style={s.wrap}>
      <Text style={s.title}>{name}</Text>
      <Text style={s.dist}>
        {!v.live ? 'Searching...' : dEst !== null ? bandFromDist(dEst) : bandText(delta)}
      </Text>
      {dEst !== null && <Text style={s.msg}>Estimated distance: {distLabel(dEst)}</Text>}

      <View
        style={[
          s.dial,
          v.showArrow && { borderColor: accent },
          found.current && v.live && s.dialFound,
        ]}
      >
        {!v.live ? (
          <Text style={s.hint}>Waiting for the tag signal</Text>
        ) : found.current ? (
          <Text style={s.foundText}>HERE</Text>
        ) : v.showArrow ? (
          <>
            {/* fixed marker at the top: the way you are facing */}
            <Text style={s.notch}>▼</Text>
            {/* edges of the uncertainty cone */}
            {[-half, half].map(d => (
              <View
                key={d}
                pointerEvents="none"
                style={[StyleSheet.absoluteFill, s.rayWrap, { transform: [{ rotate: `${v.rel + d}deg` }] }]}
              >
                <View style={[s.ray, { backgroundColor: accent }]} />
              </View>
            ))}
            <Text style={[s.arrow, { color: accent, transform: [{ rotate: `${v.rel}deg` }] }]}>
              ▲
            </Text>
          </>
        ) : (
          <View style={s.centre}>
            <Text style={s.sweep}>⟳</Text>
            <Text style={s.hint}>Turn slowly to find the direction</Text>
          </View>
        )}
      </View>

      {!!instruction && <Text style={[s.instr, { color: accent }]}>{instruction}</Text>}
      {v.showArrow && (
        <Text style={s.msg}>
          {v.solid ? 'Direction: good' : 'Direction: rough'} (±{Math.round(half)}°)
        </Text>
      )}
      {!!hint && <Text style={s.hintLine}>{hint}</Text>}
      {!!trend && <Text style={s.trend}>{trend}</Text>}
      <Text style={s.sub}>
        {v.live
          ? `${Math.round(fil.current as number)} dBm  -  reference ${ref.current} dBm  -  ${rate.toFixed(0)} readings/s`
          : ''}
      </Text>
      {!!calMsg && <Text style={s.sub}>{calMsg}</Text>}

      <View style={s.row}>
        {cal.current ? (
          <>
            <TouchableOpacity
              style={[s.btn, cal.current.until > 0 && { opacity: 0.5 }]}
              disabled={cal.current.until > 0}
              onPress={recordStep}
            >
              <Text style={s.btnText}>
                {cal.current.until > 0
                  ? 'Recording...'
                  : `Record (${cal.current.step + 1}/${CAL_STEPS.length})`}
              </Text>
            </TouchableOpacity>
            <TouchableOpacity style={s.btn} onPress={cancelCalibration}>
              <Text style={s.btnText}>Cancel</Text>
            </TouchableOpacity>
          </>
        ) : (
          <TouchableOpacity style={s.btn} onPress={startCalibration}>
            <Text style={s.btnText}>{model.current.calibrated ? 'Recalibrate' : 'Calibrate'}</Text>
          </TouchableOpacity>
        )}
        <TouchableOpacity style={s.btn} onPress={onBack}>
          <Text style={s.btnText}>Back to map</Text>
        </TouchableOpacity>
      </View>
    </View>
  );
}

const s = StyleSheet.create({
  wrap: {
    alignItems: 'center',
    padding: 20,
    backgroundColor: '#0b1d3a',
    borderRadius: 18,
    marginTop: 14,
  },
  title: { color: '#fff', fontSize: 20, fontWeight: '700' },
  dist: { color: '#FFD54F', fontSize: 28, fontWeight: '800', marginTop: 6 },
  dial: {
    width: 250,
    height: 250,
    borderRadius: 125,
    marginTop: 18,
    borderWidth: 5,
    borderColor: '#2196F3',
    alignItems: 'center',
    justifyContent: 'center',
    padding: 22,
  },
  dialFound: { backgroundColor: '#1B5E20', borderColor: '#4CAF50' },
  centre: { alignItems: 'center' },
  sweep: { color: '#2196F3', fontSize: 54 },
  notch: { position: 'absolute', top: 4, left: 0, right: 0, textAlign: 'center', color: '#fff', fontSize: 16 },
  rayWrap: { alignItems: 'center' },
  ray: { width: 3, height: 100, borderRadius: 2, opacity: 0.55 },
  arrow: { fontSize: 150 },
  hint: { color: '#BBDEFB', textAlign: 'center', fontSize: 14, marginTop: 8 },
  foundText: { color: '#fff', fontSize: 52, fontWeight: '900' },
  instr: { marginTop: 14, fontSize: 28, fontWeight: '900', textAlign: 'center' },
  msg: { color: '#fff', marginTop: 6, fontSize: 14, fontWeight: '600', textAlign: 'center' },
  hintLine: { color: '#BBDEFB', marginTop: 8, fontSize: 13, textAlign: 'center' },
  trend: { color: '#FFD54F', marginTop: 6, fontSize: 13, fontWeight: '600' },
  sub: { color: '#BBDEFB', marginTop: 10, textAlign: 'center', fontSize: 12 },
  row: { flexDirection: 'row', marginTop: 16 },
  btn: {
    marginHorizontal: 6,
    paddingVertical: 10,
    paddingHorizontal: 14,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: '#2196F3',
  },
  btnText: { color: '#2196F3', fontWeight: '700', fontSize: 14 },
});