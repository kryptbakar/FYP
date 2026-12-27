/* =====================================================================
   VYREX — Fusion Field: the live 3D network on the Command Deck.

   A dots-and-lines network that builds itself, with the real platform
   embedded in it:

     hosts (outer ring) -> tools (inner ring) -> FUSION core -> scoring
                                                  |               -> reasoning
                                                  +-> ATT&CK         -> governance

   WHAT IS REAL. Every labelled node, every coloured edge and every number
   comes from live rows (/risk/ranking, /detections/recent, /assets):
     * a host node exists because findings name that asset_id (or /assets lists it),
     * a tool node exists because findings carry that source_tool, sized by count,
     * each coloured dot IS one finding (severity colour) — hover it, click it,
     * host->tool edges exist only where that host has findings from that tool,
     * dashed arcs join tools that report on the SAME host — the cross-tool
       overlap the fusion engine correlates on,
     * green links join findings the engine actually fused (consensus.n_tools > 1),
     * the ATT&CK nodes are the technique tags on those findings.

   WHAT IS MOTION. On mount the structure assembles in data order (core,
   tools, hosts, then each finding linking to its tool) and the HUD counts it.
   After that, packets replay stored findings along their real path at a rate
   proportional to each tool's share — the HUD says "replaying" so nobody
   mistakes it for ingest. Genuinely NEW detections (the deck's 6 s feed poll)
   build in live, burst through the path and send a shockwave through the
   field, tagged LIVE. The grey mesh and the dust are decoration: unlabelled,
   uncoloured by data, so they cannot be misread as data.

   TWO CANVASES, ONE CAMERA. Both run the same perspective projection, so they
   stay locked together as the view orbits:
     * bottom — raw WebGL: ~200k dust particles animated in the vertex shader
       (one static buffer), plus the network: ~2.2k nodes simulated on the CPU,
       each linked to its 3 nearest neighbours via a spatial grid every frame.
       Links draw themselves when they form and fade when they break, so the
       mesh is always visibly re-wiring. Drawn as 1px GL lines in one buffer.
     * top — Canvas 2D: the real data, crisp labels, hover and click.
   Without WebGL (or after a context loss) the 2D layer draws the mesh itself,
   minus the dust, so the panel never goes blank.

   STILL DEPENDENCY-FREE (D-044). Raw WebGL is a browser API, not a library —
   no three.js, no CDN — so the air-gap claim survives. Colours come from the
   theme variables (D-049) and are re-read when the theme flips.
   prefers-reduced-motion skips the build, the drift and the packets.
   ===================================================================== */
'use strict';

const FF = { inst: null };

const FF_TAU = Math.PI * 2;
const FF_CAM = 950;          // camera distance; also the focal length, so s = 1 at the origin
const FF_CY = 55;            // world-y the camera looks at
const FF_AUTO = 0.05;        // idle yaw, rad/s (~2 min per turn: an instrument, not a screensaver)
const FF_MAX_PK = 120;
const FF_R_ASSET = 255, FF_Y_ASSET = -135;
const FF_R_TOOL = 150, FF_Y_TOOL = -35;
const FF_Y_CORE = 55, FF_R_TECH = 84;
const FF_DUST = 200000;      // WebGL depth dust
const FF_MESH_N = 2200;      // network nodes
const FF_MESH_K = 3;         // links per node (nearest neighbours)
const FF_MESH_D = 66;        // longest link, world units (also the grid cell size)
const FF_LINK_GROW = 0.55;   // seconds for a new link to draw itself
const FF_LINK_FADE = 0.35;   // seconds for a broken link to fade
const FF_HASH = 4096;        // spatial-hash buckets (power of two)
const FF_KNN_STRIDE = 3;     // re-search 1/3 of the nodes per frame, in rotation
                             // (nodes drift ~4 units/s; neighbours change far slower than frames)
const FF_EMPTY = new Set();

/* Deterministic 0..1 from a string, so a finding sits in the same place on
   every refresh — random placement reshuffled the field on each poll. */
function ffHash(s) {
  let x = 2166136261;
  s = String(s);
  for (let i = 0; i < s.length; i++) { x ^= s.charCodeAt(i); x = Math.imul(x, 16777619); }
  return ((x >>> 0) % 100003) / 100003;
}
function ffRGB(c) {
  c = String(c || '').trim();
  let m;
  if ((m = c.match(/^#([0-9a-f]{6})$/i))) {
    const n = parseInt(m[1], 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  if ((m = c.match(/^#([0-9a-f]{3})$/i))) return m[1].split('').map(x => parseInt(x + x, 16));
  if ((m = c.match(/rgba?\(([^)]+)\)/i))) return m[1].split(',').slice(0, 3).map(v => +v.trim() || 0);
  return [200, 200, 200];
}
const ffA = (rgb, a) => `rgba(${rgb[0]},${rgb[1]},${rgb[2]},${Math.max(0, Math.min(1, a)).toFixed(3)})`;
const ffDist = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]);
const ffSmooth = (x) => (x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x));
const ffCell = (gx, gy, gz) => ((gx + 512) * 1024 + (gy + 512)) * 1024 + (gz + 512);
const ffPad = (n, w = 2) => String(n).padStart(w, '0');
const ffClock = (d) => `${ffPad(d.getHours())}:${ffPad(d.getMinutes())}:${ffPad(d.getSeconds())}.${ffPad(d.getMilliseconds(), 3)}`;

/* ---- WebGL --------------------------------------------------------------
   GLSL ES 1.00 for the widest support (Safari included). smoothstep is only
   called with edge0 < edge1 and pow() never sees a negative base — both are
   undefined behaviour and render differently per GPU. Uniforms shared by a
   vertex and fragment shader carry an explicit, matching precision. Time-
   based values the fragment shader needs (the link pulse) are reduced to
   [0,1) on the CPU first, because mediump cannot hold "seconds since load". */
const FF_GL_CAM = `
uniform vec4 uCam;    // cos yaw, sin yaw, cos pitch, sin pitch
uniform vec4 uView;   // width, height (CSS px), fit, devicePixelRatio
const float TAU = 6.28318530718;
const float CAM = 950.0;
const float CY = 55.0;
// Identical to FusionField.proj(), so the WebGL and 2D layers stay locked.
vec3 ffProj(vec3 p) {
  float y0 = p.y - CY;
  float x1 = p.x * uCam.x - p.z * uCam.y;
  float z1 = p.x * uCam.y + p.z * uCam.x;
  float y1 = y0 * uCam.z - z1 * uCam.w;
  float z2 = y0 * uCam.w + z1 * uCam.z;
  float zc = z2 + CAM;
  float sc = (CAM / max(80.0, zc)) * uView.z;
  vec2 scr = vec2(uView.x * 0.5 + x1 * sc, uView.y * 0.5 + 8.0 - y1 * sc);
  return vec3(scr.x / uView.x * 2.0 - 1.0, 1.0 - scr.y / uView.y * 2.0, zc);
}
float ffFade(float zc) {
  float k = (zc - (CAM - 420.0)) / 840.0;
  return clamp(1.15 - k * 0.95, 0.18, 1.0);
}
`;

/* Dust: one static buffer of random seeds; position is a pure function of
   (seed, time), so the CPU never touches the 200k points after upload. */
const FF_DUST_VS = `
precision highp float;
attribute vec4 aSeed;
uniform float uTime;
uniform float uFlash;   // fusion-core flash from the data layer
uniform float uShock;   // seconds since the last LIVE detection
uniform float uReveal;  // 0..1 build progress
uniform vec3 uCore;
uniform vec3 uTint;
uniform vec3 uAccent;
uniform float uDark;
varying vec3 vCol;
varying float vA;
` + FF_GL_CAM + `
void main() {
  vec4 s = aSeed;
  float r = 150.0 + pow(s.x, 0.65) * 560.0;
  float cz = 2.0 * s.y - 1.0;
  float sz = sqrt(max(0.0, 1.0 - cz * cz));
  float ph = s.z * TAU + uTime * (0.004 + s.w * 0.01);
  vec3 p = vec3(sz * cos(ph) * r, CY + cz * r * 0.72, sz * sin(ph) * r);
  p += 10.0 * vec3(sin(uTime * 0.21 + s.w * 31.0), sin(uTime * 0.17 + s.x * 29.0), sin(uTime * 0.19 + s.z * 37.0));

  float dc = distance(p, uCore);
  float bright = 1.0 + uFlash * 0.8 * exp(-dc * dc / 30000.0);
  if (uShock < 3.0) {
    float e = (dc - uShock * 300.0) / 34.0;
    bright += 3.0 * (1.0 - uShock / 3.0) * exp(-e * e);
  }

  vec3 c = ffProj(p);
  gl_Position = vec4(c.xy, 0.0, 1.0);
  if (c.z < 80.0) gl_Position = vec4(2.0, 2.0, 2.0, 1.0);
  gl_PointSize = clamp((0.7 + s.w * 0.9) * uView.w * (CAM / max(80.0, c.z)), 1.0, 3.0);
  float reveal = smoothstep(s.x * 0.9, s.x * 0.9 + 0.1, uReveal);
  vCol = s.y > 0.93 ? uAccent : uTint;
  vA = (0.05 + 0.1 * s.z) * ffFade(c.z) * bright * reveal * mix(0.7, 1.0, uDark);
}`;

const FF_DUST_FS = `
precision mediump float;
varying vec3 vCol;
varying float vA;
void main() {
  vec2 c = gl_PointCoord - 0.5;
  float d = dot(c, c);
  if (d > 0.25) discard;
  float a = clamp(vA, 0.0, 1.0) * (1.0 - smoothstep(0.0, 0.25, d));
  gl_FragColor = vec4(vCol * a, a);   // premultiplied
}`;

/* Network: positions are written by the CPU each frame. aInfo packs
   alpha, accent mix, position along the link (0..1), and a pulse phase
   (< 0 for links that carry no signal). */
const FF_MESH_VS = `
precision highp float;
attribute vec3 aPos;
attribute vec4 aInfo;
uniform mediump float uMode;   // 0 points, 1 lines
uniform vec3 uTint;
uniform vec3 uAccent;
uniform float uDark;
varying vec3 vCol;
varying float vA;
varying float vT;
varying float vPh;
` + FF_GL_CAM + `
void main() {
  vec3 c = ffProj(aPos);
  gl_Position = vec4(c.xy, 0.0, 1.0);
  if (c.z < 80.0) gl_Position = vec4(2.0, 2.0, 2.0, 1.0);
  gl_PointSize = uMode < 0.5 ? clamp(1.9 * uView.w * (CAM / max(80.0, c.z)) * uView.z, 1.5, 5.0) : 1.0;
  vCol = mix(uTint, uAccent, aInfo.y);
  vA = aInfo.x * ffFade(c.z) * mix(0.8, 1.0, uDark);
  vT = aInfo.z;
  vPh = aInfo.w;
}`;

const FF_MESH_FS = `
precision mediump float;
uniform mediump float uMode;
uniform float uPulse;          // fract(time * speed), computed on the CPU
varying vec3 vCol;
varying float vA;
varying float vT;
varying float vPh;
void main() {
  float a = vA;
  vec3 col = vCol;
  if (uMode < 0.5) {
    vec2 c = gl_PointCoord - 0.5;
    float d = dot(c, c);
    if (d > 0.25) discard;
    a *= 1.0 - smoothstep(0.1, 0.25, d);
  } else if (vPh >= 0.0) {
    // A signal travelling along the link.
    float e = (vT - fract(uPulse + vPh)) * 12.0;
    float b = exp(-e * e);
    a += b * 0.6;
    col = mix(col, vec3(1.0), b * 0.45);
  }
  a = clamp(a, 0.0, 1.0);
  gl_FragColor = vec4(col * a, a);
}`;

function ffShader(gl, type, src) {
  const sh = gl.createShader(type);
  gl.shaderSource(sh, src);
  gl.compileShader(sh);
  if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
    const log = gl.getShaderInfoLog(sh);
    gl.deleteShader(sh);
    throw new Error(log || 'shader compile failed');
  }
  return sh;
}
function ffProgram(gl, vs, fs) {
  const p = gl.createProgram();
  gl.attachShader(p, ffShader(gl, gl.VERTEX_SHADER, vs));
  gl.attachShader(p, ffShader(gl, gl.FRAGMENT_SHADER, fs));
  gl.linkProgram(p);
  if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p) || 'link failed');
  return p;
}
function ffDust(n) {
  const a = new Float32Array(n * 4);
  for (let i = 0; i < a.length; i++) a[i] = Math.random();
  return a;
}

/* Entry point used by the deck. One live instance at a time: a re-render tears
   the previous one down first so two animation loops never fight over a canvas. */
function fusionField(d) {
  if (FF.inst) FF.inst.destroy();
  const inst = new FusionField(d);
  FF.inst = inst;
  return inst.el;
}

class FusionField {
  constructor(d) {
    this.d = d || {};
    this.rows = new Map();
    (this.d.ranking || []).forEach(f => { if (f && f.id != null) this.rows.set(f.id, f); });
    (this.d.recent || []).forEach(f => { if (f && f.id != null && !this.rows.has(f.id)) this.rows.set(f.id, f); });

    this.nodes = new Map(); this.nodeList = []; this.findings = []; this.toolNodes = [];
    this.edges = []; this.arcs = []; this.adj = new Map();
    this.packets = []; this.ripples = []; this.pending = [];
    this.sprites = new Map();

    this.reduced = typeof matchMedia === 'function'
      && matchMedia('(prefers-reduced-motion: reduce)').matches;
    // Reduced motion: start past the build, and never advance the clock.
    this.t = this.reduced ? 9 : 0;
    this.last = performance.now(); this.spawnAcc = 0; this.frame = 0;
    this.yaw = 0.62; this.pitch = -0.34; this.yawVel = FF_AUTO;
    this.drag = null; this.mouse = null; this.hover = null;
    this.coreFlash = 0; this.lastTrace = 0; this.traceHold = 0;
    this.wasConnected = false; this.dead = false; this.built = false; this.buildDone = 0;
    this.gl = null; this.glLost = false; this.shockAt = null;
    this.w = 800; this.h = 520; this.dpr = 1; this.fit = 1;
    this._p = [0, 0, 0, 0]; this._q = [0, 0, 0, 0];

    this.buildDom();
    this.readTheme();
    this.buildMesh();
    this.initGL();
    this.buildGraph();
    this.bind();
    this.loop = this.loop.bind(this);
    this.raf = requestAnimationFrame(this.loop);
  }

  /* ------------------------------------------------------------- DOM */
  buildDom() {
    this.glCanvas = h('canvas', { class: 'ff-gl', 'aria-hidden': 'true' });
    this.canvas = h('canvas', { class: 'ff-canvas', 'aria-hidden': 'true' });
    this.clockEl = h('span', { class: 'ff-clock' }, '--:--:--.---');
    this.subEl = h('div', { class: 'ff-dim' });
    this.rendEl = h('div', { class: 'ff-dim ff-rend' });
    this.statsEl = h('div', { class: 'ff-hud ff-tr' });
    this.logEl = h('div', { class: 'ff-log' });
    this.tip = h('div', { class: 'ff-tip' });
    this.emptyEl = h('div', { class: 'ff-empty' }, 'no findings yet — run a scan to build the network');
    const key = (cls, label) => h('span', { class: 'ff-key' }, h('i', { class: cls }), label);
    this.el = h('div', { class: 'ff-stage', role: 'img' },
      this.glCanvas,
      this.canvas,
      h('div', { class: 'ff-hud ff-tl' },
        h('div', null, h('span', { class: 'ff-live' }), this.clockEl),
        this.subEl, this.rendEl),
      this.statsEl,
      h('div', { class: 'ff-hud ff-bl' },
        key('k-host', 'host'), key('k-tool', 'tool'), key('k-find', 'finding'),
        key('k-core', 'fusion'), key('k-tech', 'ATT&CK'),
        h('span', { class: 'ff-dim ff-hint' }, 'drag to orbit · click a dot')),
      h('div', { class: 'ff-hud ff-br' },
        h('div', { class: 'ff-log-h' }, 'fusion trace'), this.logEl),
      this.tip, this.emptyEl);
  }

  renderStats() {
    const d = this.d, nF = this.rows.size, pairs = this.arcs.length;
    this.statsEl.replaceChildren(
      h('div', { class: 'ff-big' }, `${d.total != null ? d.total : nF} open findings → ${d.nClusters != null ? d.nClusters : '—'} clusters`),
      h('div', null, `${this.toolCount} tools · ${this.assetCount} host${this.assetCount === 1 ? '' : 's'} · ${this.techCount} ATT&CK`),
      h('div', null, `${d.corroborated || 0} corroborated · ${pairs} shared-host pair${pairs === 1 ? '' : 's'}`));
    this.emptyEl.style.display = nF ? 'none' : '';
    this.el.setAttribute('aria-label',
      `Fusion field: ${this.assetCount} hosts feed ${this.toolCount} tools; `
      + `${d.total != null ? d.total : nF} open findings fused into ${d.nClusters} clusters, ${this.techCount} ATT&CK techniques.`);
    this.updateSub();
  }

  /* While assembling, the subtitle counts real things as they link in. */
  updateSub() {
    const nF = this.rows.size;
    if (!nF) { this.subEl.textContent = 'fusion field · waiting for findings'; return; }
    if (this.t < this.buildDone) {
      const t = this.t;
      const done = (arr, lag) => arr.filter(n => t >= n.born + (lag || 0)).length;
      const hosts = this.nodeList.filter(n => n.kind === 'asset');
      this.subEl.textContent = `assembling · ${done(this.toolNodes)}/${this.toolNodes.length} tools · `
        + `${done(hosts)}/${hosts.length} hosts · ${done(this.findings, FF_LINK_GROW)}/${this.findings.length} findings linked`;
    } else {
      this.subEl.textContent = `replaying ${nF} stored findings, open and closed`;
    }
  }

  /* ----------------------------------------------------------- theme */
  readTheme() {
    const cs = getComputedStyle(document.body);
    const v = (k, fb) => ((cs.getPropertyValue(k) || '').trim() || fb);
    this.col = {
      bg: ffRGB(v('--bg', '#0A0809')), text: ffRGB(v('--text', '#EDE8EB')),
      text2: ffRGB(v('--text-2', '#CEC3CA')), muted: ffRGB(v('--muted', '#988D94')),
      accent: ffRGB(v('--accent', '#A82A47')), accentText: ffRGB(v('--accent-text', '#E47C90')),
      crit: ffRGB(v('--critical', '#EF5350')), warn: ffRGB(v('--warning', '#E0A93C')),
      ok: ffRGB(v('--success', '#34C08C')),
    };
    this.mono = v('--mono', 'ui-monospace, Menlo, monospace');
    const [r, g, b] = this.col.bg;
    this.dark = (0.2126 * r + 0.7152 * g + 0.0722 * b) < 128;
    this.sprites.clear();
    this.themeKey = document.body.className;
    this.findings.forEach(n => { n.col = this.sevCol(n.f.severity); });
    this.edges.forEach(e => { if (e.kind === 'member') e.col = e.a.col; });
  }

  sevCol(s) {
    const C = this.col;
    switch (String(s || '').toUpperCase()) {
      case 'CRITICAL': return C.crit;
      case 'HIGH': return C.warn;
      case 'MEDIUM': return C.accentText;
      case 'LOW': return C.text2;
      default: return C.muted;
    }
  }

  sprite(rgb) {
    const key = rgb.join(',');
    let s = this.sprites.get(key);
    if (s) return s;
    s = document.createElement('canvas');
    s.width = s.height = 64;
    const g = s.getContext('2d');
    const gr = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    gr.addColorStop(0, ffA(rgb, 0.9));
    gr.addColorStop(0.25, ffA(rgb, 0.3));
    gr.addColorStop(1, ffA(rgb, 0));
    g.fillStyle = gr;
    g.fillRect(0, 0, 64, 64);
    this.sprites.set(key, s);
    return s;
  }

  /* ------------------------------------------------------------ mesh */
  /* Nodes fill an ellipsoid round the platform, thinned near the centre so the
     real data stays readable. Each is born at a time set by its distance from
     the core, so the network assembles outward from the fusion engine. */
  buildMesh() {
    const N = FF_MESH_N;
    this.mb = new Float32Array(N * 3); this.mc = new Float32Array(N * 3);
    this.mf = new Float32Array(N * 3); this.mp = new Float32Array(N * 3);
    this.mborn = new Float32Array(N);
    let i = 0, guard = 0;
    while (i < N && guard++ < N * 80) {
      const x = (Math.random() * 2 - 1) * 440, y = (Math.random() * 2 - 1) * 300, z = (Math.random() * 2 - 1) * 440;
      if ((x * x) / 193600 + (y * y) / 90000 + (z * z) / 193600 > 1) continue;
      const r = Math.hypot(x, y * 1.25, z);
      if (Math.random() > 0.14 + 0.86 * ffSmooth((r - 130) / 220)) continue;
      this.mb[i * 3] = x; this.mb[i * 3 + 1] = y + FF_CY; this.mb[i * 3 + 2] = z;
      for (let a = 0; a < 3; a++) {
        this.mf[i * 3 + a] = 0.07 + Math.random() * 0.16;
        this.mp[i * 3 + a] = Math.random() * FF_TAU;
      }
      this.mborn[i] = 0.1 + Math.min(1, r / 560) * 2.6 + Math.random() * 0.3;
      i++;
    }
    this.meshN = i;
    this.pairs = new Map();
    this.meshFrame = 0;
    // Allocation-free spatial hash: bucket heads + a per-node "next" chain, and
    // each node's exact cell key so bucket collisions are filtered out.
    this.hHead = new Int32Array(FF_HASH);
    this.hNext = new Int32Array(this.meshN);
    this.hCell = new Int32Array(this.meshN);
    // Vertex budget: every node as a point + K links each, doubled for links fading out.
    this.meshCap = this.meshN + this.meshN * FF_MESH_K * 2 * 2;
    this.meshData = new Float32Array(this.meshCap * 7);
    this.meshPts = 0; this.meshLineVerts = 0;
  }

  /* One frame of the network: drift, re-link to nearest neighbours through a
     uniform grid (O(n) rather than O(n^2)), age every link, and write the
     vertex stream the GPU (or the 2D fallback) draws from. */
  stepMesh() {
    const N = this.meshN, t = this.t, D = FF_MESH_D, inv = 1 / D;
    const B = this.mb, P = this.mc, F = this.mf, PH = this.mp, BORN = this.mborn;
    for (let i = 0; i < N * 3; i++) P[i] = B[i] + 16 * Math.sin(t * F[i] + PH[i]);

    const head = this.hHead, next = this.hNext, cellOf = this.hCell, HM = FF_HASH - 1;
    head.fill(-1);
    for (let i = 0; i < N; i++) {
      if (BORN[i] > t) continue;
      const k = ffCell(Math.floor(P[i * 3] * inv), Math.floor(P[i * 3 + 1] * inv), Math.floor(P[i * 3 + 2] * inv));
      const bkt = Math.imul(k, 2654435761) >>> 20 & HM;
      cellOf[i] = k;
      next[i] = head[bkt];
      head[bkt] = i;
    }

    const frame = ++this.meshFrame, pairs = this.pairs;
    const bd = this._bd || (this._bd = new Float64Array(3)), bj = this._bj || (this._bj = new Int32Array(3));
    // Reduced motion renders once and freezes, so it searches every node in one go.
    const stride = this.reduced ? 1 : FF_KNN_STRIDE, phase = frame % stride;
    for (let i = phase; i < N; i += stride) {
      if (BORN[i] > t) continue;
      const x = P[i * 3], y = P[i * 3 + 1], z = P[i * 3 + 2];
      const gx = Math.floor(x * inv), gy = Math.floor(y * inv), gz = Math.floor(z * inv);
      bd[0] = bd[1] = bd[2] = D * D; bj[0] = bj[1] = bj[2] = -1;
      for (let dx = -1; dx <= 1; dx++) for (let dy = -1; dy <= 1; dy++) for (let dz = -1; dz <= 1; dz++) {
        const k = ffCell(gx + dx, gy + dy, gz + dz);
        for (let j = head[Math.imul(k, 2654435761) >>> 20 & HM]; j >= 0; j = next[j]) {
          if (j === i || cellOf[j] !== k) continue;
          const ex = P[j * 3] - x, ey = P[j * 3 + 1] - y, ez = P[j * 3 + 2] - z;
          const d2 = ex * ex + ey * ey + ez * ez;
          if (d2 >= bd[2]) continue;
          if (d2 < bd[0]) { bd[2] = bd[1]; bj[2] = bj[1]; bd[1] = bd[0]; bj[1] = bj[0]; bd[0] = d2; bj[0] = j; }
          else if (d2 < bd[1]) { bd[2] = bd[1]; bj[2] = bj[1]; bd[1] = d2; bj[1] = j; }
          else { bd[2] = d2; bj[2] = j; }
        }
      }
      for (let m = 0; m < FF_MESH_K; m++) {
        const j = bj[m];
        if (j < 0) continue;
        const key = i < j ? i * N + j : j * N + i;
        const st = pairs.get(key);
        if (!st) pairs.set(key, { b: t, d: -1, f: frame });
        else { st.f = frame; st.d = -1; }
      }
    }

    // ---- vertex stream: points first, then links ----
    const out = this.meshData, core = this.core ? this.core.pos : [0, FF_Y_CORE, 0];
    const cx0 = core[0], cy0 = core[1], cz0 = core[2];
    const acc = (x, y, z) => {
      const ex = x - cx0, ey = y - cy0, ez = z - cz0;
      return Math.max(0, Math.min(0.7, 1 - Math.sqrt(ex * ex + ey * ey + ez * ez) / 330));
    };
    let v = 0;
    for (let i = 0; i < N; i++) {
      const ap = this.reduced ? 1 : ffSmooth((t - BORN[i]) / 0.5);
      if (ap <= 0) continue;
      const o = v * 7, x = P[i * 3], y = P[i * 3 + 1], z = P[i * 3 + 2];
      out[o] = x; out[o + 1] = y; out[o + 2] = z;
      out[o + 3] = 0.5 * ap; out[o + 4] = acc(x, y, z); out[o + 5] = 0; out[o + 6] = -1;
      v++;
    }
    this.meshPts = v;
    const reduced = this.reduced, cap = this.meshCap;
    // forEach, not for..of: destructuring [key, st] allocated an array per link per frame.
    pairs.forEach((st, key) => {
      // A live link is re-confirmed by one of its endpoints at least once per
      // stride; missing a whole rotation means it broke, so start fading.
      if (st.d < 0 && frame - st.f >= stride) st.d = t;
      if (st.d >= 0 && (reduced || t - st.d > FF_LINK_FADE)) { pairs.delete(key); return; }
      if (v + 2 > cap) return;
      const a = (key / N) | 0, b = key - a * N;
      // Draw from the older endpoint toward the newer one: links grow outward.
      const i0 = BORN[b] < BORN[a] ? b : a, i1 = i0 === a ? b : a;
      const x0 = P[i0 * 3], y0 = P[i0 * 3 + 1], z0 = P[i0 * 3 + 2];
      const x1 = P[i1 * 3], y1 = P[i1 * 3 + 1], z1 = P[i1 * 3 + 2];
      const ex = x1 - x0, ey = y1 - y0, ez = z1 - z0;
      const dd = Math.sqrt(ex * ex + ey * ey + ez * ez);
      const q = dd >= D ? 0 : 1 - dd / D;
      const len = q * Math.sqrt(q);                          // ~q^1.5: stretched links thin out smoothly
      const die = st.d >= 0 ? 1 - (t - st.d) / FF_LINK_FADE : 1;
      const al = 0.4 * len * die;
      if (al < 0.004) return;
      const g = reduced ? 1 : ffSmooth((t - st.b) / FF_LINK_GROW);
      const xm = x0 + ex * g, ym = y0 + ey * g, zm = z0 + ez * g;
      const ac = acc((x0 + x1) / 2, (y0 + y1) / 2, (z0 + z1) / 2);
      const hsh = (Math.imul(key, 2654435761) >>> 0) / 4294967296;
      const ph = hsh < 0.16 ? hsh * 6.25 : -1;               // ~16% of links carry a signal
      let o = v * 7;
      out[o] = x0; out[o + 1] = y0; out[o + 2] = z0; out[o + 3] = al; out[o + 4] = ac; out[o + 5] = 0; out[o + 6] = ph;
      o += 7;
      out[o] = xm; out[o + 1] = ym; out[o + 2] = zm; out[o + 3] = al; out[o + 4] = ac; out[o + 5] = g; out[o + 6] = ph;
      v += 2;
    });
    this.meshLineVerts = v - this.meshPts;
  }

  /* ------------------------------------------------------------ WebGL */
  initGL() {
    this.gl = null;
    let gl = null;
    try {
      const opts = { alpha: false, antialias: true, depth: false, stencil: false,
                     premultipliedAlpha: true, preserveDrawingBuffer: false,
                     powerPreference: 'high-performance' };
      gl = this.glCanvas.getContext('webgl', opts) || this.glCanvas.getContext('experimental-webgl', opts);
    } catch { gl = null; }
    if (!gl) { this.glFallback('WebGL unavailable'); return; }
    try {
      const dust = ffProgram(gl, FF_DUST_VS, FF_DUST_FS);
      const mesh = ffProgram(gl, FF_MESH_VS, FF_MESH_FS);
      const dustBuf = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, dustBuf);
      gl.bufferData(gl.ARRAY_BUFFER, ffDust(FF_DUST), gl.STATIC_DRAW);
      const meshBuf = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, meshBuf);
      gl.bufferData(gl.ARRAY_BUFFER, this.meshData.byteLength, gl.DYNAMIC_DRAW);
      const U = (p, n) => gl.getUniformLocation(p, n);
      this.glp = {
        dust: {
          prog: dust, buf: dustBuf, aSeed: gl.getAttribLocation(dust, 'aSeed'),
          uCam: U(dust, 'uCam'), uView: U(dust, 'uView'), uTime: U(dust, 'uTime'),
          uFlash: U(dust, 'uFlash'), uShock: U(dust, 'uShock'), uReveal: U(dust, 'uReveal'),
          uCore: U(dust, 'uCore'), uTint: U(dust, 'uTint'), uAccent: U(dust, 'uAccent'), uDark: U(dust, 'uDark'),
        },
        mesh: {
          prog: mesh, buf: meshBuf,
          aPos: gl.getAttribLocation(mesh, 'aPos'), aInfo: gl.getAttribLocation(mesh, 'aInfo'),
          uCam: U(mesh, 'uCam'), uView: U(mesh, 'uView'), uMode: U(mesh, 'uMode'),
          uTint: U(mesh, 'uTint'), uAccent: U(mesh, 'uAccent'), uDark: U(mesh, 'uDark'), uPulse: U(mesh, 'uPulse'),
        },
      };
      gl.disable(gl.DEPTH_TEST);
      gl.enable(gl.BLEND);
      this.gl = gl;
      this.glLost = false;
      this.el.classList.remove('no-gl');
      this.rendEl.textContent = `WebGL · ${this.meshN.toLocaleString()} nodes · ${FF_DUST.toLocaleString()} particles`;
      if (!this.glHooked) {
        this.glHooked = true;
        this.onGLLost = (e) => { e.preventDefault(); this.glLost = true; this.glFallback('WebGL context lost'); };
        this.onGLRestored = () => this.initGL();
        this.glCanvas.addEventListener('webglcontextlost', this.onGLLost);
        this.glCanvas.addEventListener('webglcontextrestored', this.onGLRestored);
      }
    } catch (err) {
      console.warn('[fusion-field] WebGL init failed, using 2D fallback:', err && err.message);
      this.gl = null;
      this.glFallback('WebGL init failed');
    }
  }

  glFallback(why) {
    this.el.classList.add('no-gl');
    this.rendEl.textContent = `canvas 2D · ${why}`;
  }

  get glOn() { return !!this.gl && !this.glLost; }

  drawGL() {
    const gl = this.gl, G = this.glp, C = this.col;
    const tint = this.dark ? C.text2 : C.muted;
    const tf = (u, c) => gl.uniform3f(u, c[0] / 255, c[1] / 255, c[2] / 255);
    const cam = (p) => {
      gl.uniform4f(p.uCam, this.cyaw, this.syaw, this.cpit, this.spit);
      gl.uniform4f(p.uView, this.w, this.h, this.fit, this.dpr);
    };
    gl.viewport(0, 0, this.glCanvas.width, this.glCanvas.height);
    gl.clearColor(C.bg[0] / 255, C.bg[1] / 255, C.bg[2] / 255, 1);
    gl.clear(gl.COLOR_BUFFER_BIT);
    // Additive light on dark; premultiplied "over" on light, where adding
    // 200k points would wash the ground out to white.
    if (this.dark) gl.blendFunc(gl.ONE, gl.ONE);
    else gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);

    // ---- dust ----
    const d = G.dust;
    gl.useProgram(d.prog);
    gl.bindBuffer(gl.ARRAY_BUFFER, d.buf);
    gl.enableVertexAttribArray(d.aSeed);
    gl.vertexAttribPointer(d.aSeed, 4, gl.FLOAT, false, 16, 0);
    cam(d);
    gl.uniform1f(d.uTime, this.t);
    gl.uniform1f(d.uFlash, this.coreFlash);
    gl.uniform1f(d.uShock, this.shockAt != null ? this.t - this.shockAt : 99);
    gl.uniform1f(d.uReveal, this.reduced ? 1 : Math.min(1, this.t / 3));
    gl.uniform3f(d.uCore, this.core.pos[0], this.core.pos[1], this.core.pos[2]);
    tf(d.uTint, tint); tf(d.uAccent, C.accentText);
    gl.uniform1f(d.uDark, this.dark ? 1 : 0);
    gl.drawArrays(gl.POINTS, 0, FF_DUST);
    gl.disableVertexAttribArray(d.aSeed);

    // ---- network ----
    const m = G.mesh, n = this.meshPts + this.meshLineVerts;
    if (!n) return;
    gl.useProgram(m.prog);
    gl.bindBuffer(gl.ARRAY_BUFFER, m.buf);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.meshData.subarray(0, n * 7));
    gl.enableVertexAttribArray(m.aPos);
    gl.vertexAttribPointer(m.aPos, 3, gl.FLOAT, false, 28, 0);
    gl.enableVertexAttribArray(m.aInfo);
    gl.vertexAttribPointer(m.aInfo, 4, gl.FLOAT, false, 28, 12);
    cam(m);
    tf(m.uTint, tint); tf(m.uAccent, C.accentText);
    gl.uniform1f(m.uDark, this.dark ? 1 : 0);
    gl.uniform1f(m.uPulse, (this.t * 0.32) % 1);
    gl.uniform1f(m.uMode, 1);
    if (this.meshLineVerts) gl.drawArrays(gl.LINES, this.meshPts, this.meshLineVerts);
    gl.uniform1f(m.uMode, 0);
    gl.drawArrays(gl.POINTS, 0, this.meshPts);
    gl.disableVertexAttribArray(m.aPos);
    gl.disableVertexAttribArray(m.aInfo);
  }

  /* ----------------------------------------------------------- graph */
  /* Nodes are reused by id across rebuilds, so packets in flight keep valid
     references, and a node keeps its birth time — only genuinely new nodes
     build in. */
  node(id, props, born) {
    let n = this.nodes.get(id);
    if (!n) {
      n = { id, pos: [0, 0, 0], base: [0, 0, 0], sp: [0, 0, FF_CAM, 1], flash: 0, fresh: 0,
            born: this.built ? this.t + 0.05 : born };
      this.nodes.set(id, n);
    }
    Object.assign(n, props);
    this._keep.add(id);
    return n;
  }

  link(a, b) {
    if (!a || !b) return;
    if (!this.adj.has(a.id)) this.adj.set(a.id, new Set());
    if (!this.adj.has(b.id)) this.adj.set(b.id, new Set());
    this.adj.get(a.id).add(b.id);
    this.adj.get(b.id).add(a.id);
  }

  edge(a, b, kind, props) {
    if (!a || !b) return;
    this.edges.push(Object.assign({ a, b, kind, flow: true, alpha: 0.3, lw: 0.8, col: this.col.text2 }, props));
    this.link(a, b);
  }

  buildGraph() {
    const d = this.d, C = this.col;
    this._keep = new Set();
    this.edges = []; this.arcs = []; this.adj = new Map();

    const byTool = new Map(), byAsset = new Map(), pair = new Map(), techs = new Map();
    const hostName = new Map();
    (d.assets || []).forEach(a => {
      const id = a.host_id || a.hostname;
      if (!id) return;
      hostName.set(id, a.hostname || id);
      if (!byAsset.has(id)) byAsset.set(id, 0);
    });
    for (const f of this.rows.values()) {
      const t = f.source_tool || 'agent', a = f.asset_id || 'unknown';
      byTool.set(t, (byTool.get(t) || 0) + 1);
      byAsset.set(a, (byAsset.get(a) || 0) + 1);
      const k = a + '\u0000' + t;
      pair.set(k, (pair.get(k) || 0) + 1);
      const tech = f.attack || (f.consensus && f.consensus.attack);
      if (tech) techs.set(tech, (techs.get(tech) || 0) + 1);
    }

    // ---- build schedule (seconds) — the structure assembles in data order ----
    // core 0.25 -> tools from 0.7 -> hosts from 1.5 -> spine/ATT&CK ~2 -> findings from 2.4

    this.core = this.node('core', { kind: 'core', label: 'FUSION ENGINE', base: [0, FF_Y_CORE, 0], r: 9 }, 0.25);

    const tools = [...byTool].sort((p, q) => q[1] - p[1]);
    const toolMax = Math.max(1, ...byTool.values());
    const toolNode = new Map();
    tools.forEach(([t, n], i) => {
      const ang = (i / Math.max(1, tools.length)) * FF_TAU + 0.35;
      toolNode.set(t, this.node('t:' + t, {
        kind: 'tool', label: t, n, ang, bob: ffHash(t) * FF_TAU, idx: i,
        base: [Math.cos(ang) * FF_R_TOOL, FF_Y_TOOL, Math.sin(ang) * FF_R_TOOL],
        r: 5 + 3 * Math.sqrt(n / toolMax),
      }, 0.7 + i * 0.2));
    });
    this.toolNodes = tools.map(([t]) => toolNode.get(t));

    // Hosts sit near the tools that report on them, so host->tool edges stay
    // short and the picture reads as structure. Hosts with no findings fill gaps.
    const assets = [...byAsset];
    const assetMax = Math.max(1, ...byAsset.values());
    const slots = assets.map(([a, n]) => {
      let sx = 0, sy = 0;
      for (const [t] of tools) {
        const w = pair.get(a + '\u0000' + t) || 0;
        if (w) { const tn = toolNode.get(t); sx += w * Math.cos(tn.ang); sy += w * Math.sin(tn.ang); }
      }
      return { a, n, ang: (sx || sy) ? Math.atan2(sy, sx) : null };
    });
    const loose = slots.filter(s => s.ang == null);
    loose.forEach((s, i) => { s.ang = (i / Math.max(1, loose.length)) * FF_TAU + 1.1; });
    ffSpread(slots, Math.min(0.95, (FF_TAU / Math.max(1, slots.length)) * 0.8));
    const assetNode = new Map();
    slots.sort((p, q) => q.n - p.n).forEach((s, i) => {
      assetNode.set(s.a, this.node('a:' + s.a, {
        kind: 'asset', label: hostName.get(s.a) || s.a, hostId: s.a, n: s.n, ang: s.ang,
        bob: ffHash(s.a) * FF_TAU,
        base: [Math.cos(s.ang) * FF_R_ASSET, FF_Y_ASSET, Math.sin(s.ang) * FF_R_ASSET],
        r: 3.5 + 1.5 * Math.sqrt(s.n / assetMax),
      }, 1.5 + i * 0.18));
    });

    const scored = d.scored != null ? d.scored : this.rows.size;
    const invs = (d.invs || []).length;
    const agent = d.agent || {};
    this.scoringFlow = scored > 0;
    this.scoring = this.node('o:score', {
      kind: 'out', label: 'SCORING', sub: 'composite + ML + SHAP', flow: this.scoringFlow,
      base: [0, FF_Y_CORE + 82, 0], r: 4.5,
    }, 2.0);
    const reason = this.node('o:reason', {
      kind: 'out', label: 'REASONING', sub: agent.model || 'LangGraph', flow: invs > 0,
      base: [0, FF_Y_CORE + 142, 0], r: 4.5,
    }, 2.25);
    const govern = this.node('o:govern', {
      kind: 'out', label: 'GOVERNANCE', sub: 'two-person · Ed25519', flow: false,
      base: [0, FF_Y_CORE + 194, 0], r: 4.5,
    }, 2.5);

    const techList = [...techs].sort((p, q) => q[1] - p[1]);
    const techMax = Math.max(1, ...techs.values());
    const techNode = new Map();
    techList.forEach(([t, n], i) => {
      const ang = (i / Math.max(1, techList.length)) * FF_TAU + 0.9;
      techNode.set(t, this.node('x:' + t, {
        kind: 'tech', label: t, n, ang,
        base: [Math.cos(ang) * FF_R_TECH, FF_Y_CORE - 6, Math.sin(ang) * FF_R_TECH],
        r: 2.6 + 1.4 * Math.sqrt(n / techMax),
      }, 2.1 + i * 0.12));
    });

    this.findings = [];
    const perTool = new Map();
    for (const f of this.rows.values()) {
      const tn = toolNode.get(f.source_tool || 'agent');
      const an = assetNode.get(f.asset_id || 'unknown');
      const key = String(f.id);
      const u = ffHash(key + 'u'), v = ffHash(key + 'v'), w = ffHash(key + 'w');
      const phi = 0.6 + v * 1.95;
      const risk = f.risk_score != null ? +f.risk_score : 0;
      const tech = f.attack || (f.consensus && f.consensus.attack);
      const k = perTool.get(tn) || 0;
      perTool.set(tn, k + 1);
      this.findings.push(this.node('f:' + key, {
        kind: 'finding', f, tool: tn, asset: an, tech: tech ? techNode.get(tech) : null,
        th0: u * FF_TAU, sphi: Math.sin(phi), cphi: Math.cos(phi),
        rad: 22 + w * 30 + Math.min(16, (tn ? tn.n : 1) * 0.6),
        om: (0.08 + w * 0.16) * (u > 0.5 ? 1 : -1),
        r: 1.7 + Math.min(1, risk / 100) * 1.6,
        col: this.sevCol(f.severity),
      }, 2.4 + (tn ? tn.idx : 0) * 0.12 + k * 0.04));
    }

    // ---- edges ----
    const pairMax = Math.max(1, ...pair.values());
    for (const [k, w] of pair) {
      const [a, t] = k.split('\u0000');
      this.edge(assetNode.get(a), toolNode.get(t), 'feed', {
        alpha: 0.32 + 0.3 * (w / pairMax), lw: 0.7 + 0.8 * Math.sqrt(w / pairMax), col: C.text2, w,
      });
    }
    for (const tn of this.toolNodes) {
      this.edge(tn, this.core, 'ingest', {
        alpha: 0.5 + 0.3 * (tn.n / toolMax), lw: 0.8 + 0.8 * Math.sqrt(tn.n / toolMax), col: C.accentText,
      });
    }
    for (const fn of this.findings) {
      this.edge(fn, fn.tool, 'member', { alpha: 0.32, lw: 0.6, col: fn.col });
      if (fn.asset) this.link(fn, fn.asset);
      if (fn.tech) this.link(fn, fn.tech);
    }
    for (const [, xn] of techNode) {
      this.edge(this.core, xn, 'tag', { alpha: 0.3 + 0.25 * (xn.n / techMax), lw: 0.6, col: C.warn });
    }
    this.edge(this.core, this.scoring, 'spine', { flow: this.scoringFlow, alpha: 0.55, lw: 1, col: C.ok });
    this.edge(this.scoring, reason, 'spine', { flow: reason.flow, alpha: reason.flow ? 0.5 : 0.25, lw: 0.8, col: C.ok });
    this.edge(reason, govern, 'spine', { flow: false, alpha: 0.25, lw: 0.8, col: C.ok });

    // Findings the engine actually fused across tools — the one edge type that IS fusion.
    for (const fn of this.findings) {
      const c = fn.f.consensus;
      if (!c || !(c.n_tools > 1) || c.primary == null || c.primary === fn.f.id) continue;
      const prim = this.nodes.get('f:' + c.primary);
      if (prim && this._keep.has(prim.id)) this.edge(fn, prim, 'fused', { alpha: 0.9, lw: 1.2, col: C.ok });
    }

    // Tools that report on the same host: the cross-tool overlap fusion keys on.
    const sharedBy = new Map();
    for (const [a] of byAsset) {
      const ts = tools.map(([t]) => t).filter(t => pair.has(a + '\u0000' + t));
      for (let i = 0; i < ts.length; i++) {
        for (let j = i + 1; j < ts.length; j++) {
          const k = ts[i] + '\u0000' + ts[j];
          if (!sharedBy.has(k)) sharedBy.set(k, []);
          sharedBy.get(k).push(hostName.get(a) || a);
        }
      }
    }
    for (const [k, hosts] of sharedBy) {
      const [p, q] = k.split('\u0000');
      this.arcs.push({ a: toolNode.get(p), b: toolNode.get(q), hosts, ph: ffHash(k) });
    }

    for (const id of [...this.nodes.keys()]) if (!this._keep.has(id)) this.nodes.delete(id);
    this.nodeList = [...this.nodes.values()];
    this.toolCount = tools.length;
    this.assetCount = assets.length;
    this.techCount = techList.length;
    this.rate = this.findings.length ? Math.min(8, 1 + this.findings.length * 0.2) : 0;
    const lastBorn = Math.max(0, ...this.nodeList.map(n => n.born));
    this.buildDone = Math.max(this.buildDone, lastBorn + FF_LINK_GROW + 0.1);
    this.built = true;
    this.renderStats();
  }

  appear(n) { return this.reduced ? 1 : ffSmooth((this.t - n.born) / 0.4); }
  grow(a, b) { return this.reduced ? 1 : ffSmooth((this.t - Math.max(a.born, b.born)) / FF_LINK_GROW); }

  /* ---------------------------------------------------------- events */
  bind() {
    const cv = this.canvas;
    this.onDown = (e) => {
      this.drag = { x: e.clientX, y: e.clientY, moved: 0 };
      try { cv.setPointerCapture(e.pointerId); } catch {}
      cv.classList.add('is-drag');
    };
    this.onMove = (e) => {
      const r = cv.getBoundingClientRect();
      this.mouse = [e.clientX - r.left, e.clientY - r.top];
      if (this.drag) {
        const dx = e.clientX - this.drag.x, dy = e.clientY - this.drag.y;
        this.drag.x = e.clientX; this.drag.y = e.clientY;
        this.drag.moved += Math.abs(dx) + Math.abs(dy);
        this.yaw += dx * 0.0065;
        this.pitch = Math.max(-1.15, Math.min(0.25, this.pitch + dy * 0.0045));
        this.yawVel = Math.max(-2.5, Math.min(2.5, dx * 0.14));
        this.setHover(null);
        return;
      }
      this.pick();
    };
    this.onUp = () => {
      if (!this.drag) return;
      const click = this.drag.moved < 5;
      this.drag = null;
      cv.classList.remove('is-drag');
      if (click) this.click();
    };
    this.onLeave = () => { this.mouse = null; this.setHover(null); };
    cv.addEventListener('pointerdown', this.onDown);
    cv.addEventListener('pointermove', this.onMove);
    cv.addEventListener('pointerup', this.onUp);
    cv.addEventListener('pointercancel', this.onUp);
    cv.addEventListener('pointerleave', this.onLeave);
    if (typeof ResizeObserver === 'function') {
      this.ro = new ResizeObserver(() => this.resize());
      this.ro.observe(this.el);
    } else {
      this.onResize = () => this.resize();
      addEventListener('resize', this.onResize);
    }
    this.resize();
  }

  resize() {
    const w = this.el.clientWidth || 800, h = this.el.clientHeight || 520;
    this.dpr = Math.min(2, window.devicePixelRatio || 1);
    this.w = w; this.h = h;
    this.canvas.width = this.glCanvas.width = Math.round(w * this.dpr);
    this.canvas.height = this.glCanvas.height = Math.round(h * this.dpr);
    this.ctx = this.canvas.getContext('2d');
    this.fit = Math.max(0.35, Math.min(w / 700, h / 545));
  }

  pick() {
    if (!this.mouse) return;
    const [mx, my] = this.mouse;
    let best = null, bestD = Infinity;
    for (const n of this.nodeList) {
      if (this.appear(n) < 0.5) continue;
      const [x, y, , s] = n.sp;
      const R = n.r * s;
      const reach = n.kind === 'finding' ? Math.max(6, R + 3) : Math.max(10, R * 1.6 + 4);
      const dd = Math.hypot(x - mx, y - my);
      const score = dd - (n.kind === 'finding' ? 0 : 3);
      if (dd <= reach && score < bestD) { best = n; bestD = score; }
    }
    this.setHover(best);
  }

  setHover(n) {
    this.hover = n;
    this.canvas.style.cursor = n && n.kind === 'finding' ? 'pointer' : '';
    if (!n || !this.mouse) { this.tip.classList.remove('on'); return; }
    this.tip.replaceChildren(...this.tipLines(n).map((l, i) =>
      h('div', { class: i ? 'ff-tip-s' : 'ff-tip-t' }, l)));
    this.tip.classList.toggle('is-left', this.mouse[0] > this.w - 260);
    this.tip.style.left = this.mouse[0] + 'px';
    this.tip.style.top = this.mouse[1] + 'px';
    this.tip.classList.add('on');
  }

  tipLines(n) {
    const d = this.d;
    switch (n.kind) {
      case 'finding': {
        const f = n.f, c = f.consensus || {};
        const bits = [f.source_tool || 'agent', f.asset_id || '—', (f.severity || '').toUpperCase(),
                      'risk ' + (f.risk_score != null ? Math.round(+f.risk_score) : '—')];
        const extra = [f.kev ? 'CISA KEV' : null, (f.attack || c.attack) || null,
                       c.n_tools > 1 ? `fused ×${c.n_tools}: ${(c.tools || []).join('+')}` : null,
                       c.primary != null ? 'cluster #' + c.primary : null].filter(Boolean);
        return [f.title || f.cve_id || 'finding ' + f.id, bits.join(' · '), extra.join(' · ')].filter(Boolean);
      }
      case 'tool': {
        const hosts = new Set(this.findings.filter(x => x.tool === n && x.asset).map(x => x.asset.label));
        return [n.label, `${n.n} finding${n.n === 1 ? '' : 's'} on ${hosts.size} host${hosts.size === 1 ? '' : 's'}`];
      }
      case 'asset': {
        const ts = new Set(this.findings.filter(x => x.asset === n && x.tool).map(x => x.tool.label));
        return [n.label + (n.hostId !== n.label ? ` (${n.hostId})` : ''),
                `${n.n} finding${n.n === 1 ? '' : 's'}` + (ts.size ? ' · ' + [...ts].join(', ') : '')];
      }
      case 'core':
        return ['Fusion engine', `${this.rows.size} findings → ${d.nClusters != null ? d.nClusters : '—'} clusters`,
                `${d.corroborated || 0} corroborated by more than one tool`];
      case 'tech':
        return [n.label + ' (MITRE ATT&CK)', `${n.n} finding${n.n === 1 ? '' : 's'} tagged`];
      case 'out':
        return [n.label, n.sub, n.flow ? 'active' : (n.label === 'GOVERNANCE' ? 'permanent actions need two people' : 'idle')];
      default:
        return [n.label || n.id];
    }
  }

  click() {
    const n = this.hover;
    if (n && n.kind === 'finding' && typeof openFinding === 'function') openFinding(n.f.id);
  }

  /* -------------------------------------------------- live detections */
  /* Called from the deck's feed poll with rows it has never shown. Nothing
     fires here unless the backend actually returned something new. */
  pulse(rows) {
    if (this.dead || !rows || !rows.length) return;
    let changed = false;
    for (const f of rows) {
      if (f && f.id != null && !this.rows.has(f.id)) { this.rows.set(f.id, f); changed = true; }
    }
    if (changed) this.buildGraph();
    this.shockAt = this.t;
    rows.forEach((f, i) => {
      const fn = f && this.nodes.get('f:' + f.id);
      if (!fn) return;
      fn.fresh = 12;
      // Let the new node link itself in before its packets leave.
      const start = Math.max(this.t, fn.born + FF_LINK_GROW);
      for (let k = 0; k < 3; k++) this.pending.push({ at: start + i * 0.25 + k * 0.18, fn });
      if (fn.tool) this.ripple(fn.tool, fn.col, 30, 1.2);
    });
  }

  /* ---------------------------------------------------------- packets */
  spawn(fn, live) {
    if (!fn || (!live && this.packets.length >= FF_MAX_PK)) return;
    const path = [fn.asset, fn, fn.tool, this.core];
    if (this.scoringFlow) path.push(this.scoring);
    const p = path.filter(Boolean);
    if (p.length < 2) return;
    this.packets.push({
      path: p, seg: 0, u: 0, pos: p[0].pos.slice(), hist: [],
      speed: live ? 320 : 220 + Math.random() * 60, col: fn.col, live, fn, f: fn.f, done: false,
    });
  }

  branch(to) {
    if (!to || this.packets.length >= FF_MAX_PK) return;
    this.packets.push({
      path: [this.core, to], seg: 0, u: 0, pos: this.core.pos.slice(), hist: [],
      speed: 160, col: this.col.warn, live: false, fn: null, f: null, done: false, small: true,
    });
  }

  step(p, dt) {
    let rem = p.speed * dt;
    while (rem > 0 && !p.done) {
      const A = p.path[p.seg].pos, B = p.path[p.seg + 1].pos;
      const L = Math.max(1e-3, ffDist(A, B));
      const left = (1 - p.u) * L;
      if (rem < left) { p.u += rem / L; rem = 0; }
      else {
        rem -= left; p.seg++; p.u = 0;
        this.arrive(p, p.path[p.seg]);
        if (p.seg >= p.path.length - 1) p.done = true;
      }
    }
    if (p.done) {
      const E = p.path[p.path.length - 1].pos;
      p.pos[0] = E[0]; p.pos[1] = E[1]; p.pos[2] = E[2];
    } else {
      const A = p.path[p.seg].pos, B = p.path[p.seg + 1].pos;
      p.pos[0] = A[0] + (B[0] - A[0]) * p.u;
      p.pos[1] = A[1] + (B[1] - A[1]) * p.u;
      p.pos[2] = A[2] + (B[2] - A[2]) * p.u;
    }
    p.hist.push(p.pos.slice());
    if (p.hist.length > 14) p.hist.shift();
  }

  arrive(p, n) {
    n.flash = 1;
    if (n === this.core) {
      this.coreFlash = Math.min(1.5, this.coreFlash + (p.live ? 1.1 : 0.25));
      this.ripple(n, p.live ? this.col.accentText : p.col, p.live ? 46 : 20, p.live ? 1.4 : 0.8);
      if (p.f) {
        this.trace(p);
        if (p.fn && p.fn.tech) this.branch(p.fn.tech);
      }
    } else if (n.kind === 'out') {
      this.ripple(n, this.col.ok, 14, 0.7);
    }
  }

  ripple(n, col, r1, dur) {
    if (this.ripples.length > 50) this.ripples.shift();
    this.ripples.push({ n, col, r1, dur, t0: this.t });
  }

  /* One line per packet reaching the core, millisecond-stamped. Replays are
     throttled to keep it legible. A LIVE line always prints, holds the trace
     for 3 s, and is evicted only after replay lines (and only once it is 20 s
     old) — otherwise the replay churn pushed it out before anyone could read it. */
  trace(p) {
    const now = performance.now();
    if (!p.live && (now - this.lastTrace < 160 || now < this.traceHold)) return;
    this.lastTrace = now;
    if (p.live) this.traceHold = now + 3000;
    const f = p.f, c = f.consensus || {};
    const ident = f.cve_id || String(f.title || 'finding ' + f.id).slice(0, 30);
    const score = f.risk_score != null ? Math.round(+f.risk_score) : '—';
    const fused = c.n_tools > 1 ? ` ×${c.n_tools}` : '';
    const cluster = c.primary != null ? ' #' + c.primary : '';
    const line = h('div', { class: 'ff-log-line' + (p.live ? ' is-live' : '') },
      h('span', { class: 'ff-t' }, ffClock(new Date())), ' ',
      h('span', { class: 'ff-tool' }, f.source_tool || 'agent'), ' ',
      ident, ` → cluster${cluster}${fused} · risk ${score}`,
      p.live ? h('span', { class: 'ff-tag' }, 'LIVE') : null);
    line._ffLive = p.live ? now : 0;
    this.logEl.prepend(line);
    while (this.logEl.children.length > 6) {
      const kids = [...this.logEl.children].reverse();
      (kids.find(k => !k._ffLive || now - k._ffLive > 20000) || this.logEl.lastChild).remove();
    }
  }

  /* ------------------------------------------------------------- loop */
  loop(now) {
    if (this.dead) return;
    if (this.el.isConnected) this.wasConnected = true;
    else if (this.wasConnected) { this.destroy(); return; }
    this.raf = requestAnimationFrame(this.loop);
    const dt = Math.min(0.05, Math.max(0, (now - this.last) / 1000));
    this.last = now;
    if (document.hidden || !this.ctx) return;
    if (document.body.className !== this.themeKey) this.readTheme();
    this.frame++;
    if (!this.reduced) this.t += dt;
    this.update(dt);
    this.draw();
    if (!this.reduced || this.frame % 15 === 0) this.clockEl.textContent = ffClock(new Date());
    if (this.frame % 6 === 0) {
      if (this.t < this.buildDone + 0.2) this.updateSub();
      if (this.mouse && !this.drag) this.pick();
    }
  }

  update(dt) {
    const moving = !this.reduced;
    if (!this.drag && moving) {
      this.yawVel += (FF_AUTO - this.yawVel) * Math.min(1, dt * 0.9);
      this.yaw += this.yawVel * dt;
    }
    const t = this.t;
    for (const n of this.nodeList) {
      if (n.kind === 'finding') {
        const tb = n.tool ? n.tool.pos : [0, FF_Y_TOOL, 0];
        const a = n.th0 + n.om * t;
        n.pos[0] = tb[0] + n.rad * n.sphi * Math.cos(a);
        n.pos[1] = tb[1] + n.rad * n.cphi * 0.7;
        n.pos[2] = tb[2] + n.rad * n.sphi * Math.sin(a);
      } else {
        const bob = (n.kind === 'tool' || n.kind === 'asset') ? Math.sin(t * 0.6 + n.bob) * 2.5 : 0;
        n.pos[0] = n.base[0]; n.pos[1] = n.base[1] + bob; n.pos[2] = n.base[2];
      }
      if (n.flash > 0) n.flash = Math.max(0, n.flash - dt * 2.2);
      if (n.fresh > 0) n.fresh = Math.max(0, n.fresh - dt);
    }
    this.stepMesh();
    this.coreFlash = Math.max(0, this.coreFlash - dt * 1.8);

    if (this.pending.length) {
      const due = this.pending.filter(q => q.at <= t);
      if (due.length) {
        this.pending = this.pending.filter(q => q.at > t);
        due.forEach(q => this.spawn(q.fn, true));
      }
    }
    // Replays start once the structure has finished assembling.
    if (moving && this.rate && t >= this.buildDone) {
      this.spawnAcc += dt * this.rate * (0.55 + Math.random() * 0.9);
      while (this.spawnAcc >= 1) {
        this.spawnAcc -= 1;
        this.spawn(this.findings[(Math.random() * this.findings.length) | 0], false);
      }
    }
    if (moving) for (const p of this.packets) this.step(p, dt);
    this.packets = this.packets.filter(p => !p.done);
    this.ripples = this.ripples.filter(r => t - r.t0 < r.dur);
  }

  /* ------------------------------------------------------------- draw */
  proj(p, out) {
    const x = p[0], y = p[1] - FF_CY, z = p[2];
    const x1 = x * this.cyaw - z * this.syaw, z1 = x * this.syaw + z * this.cyaw;
    const y1 = y * this.cpit - z1 * this.spit, z2 = y * this.spit + z1 * this.cpit;
    const zc = z2 + FF_CAM;
    const s = (FF_CAM / Math.max(80, zc)) * this.fit;
    out[0] = this.w / 2 + x1 * s;
    out[1] = this.h / 2 + 8 - y1 * s;
    out[2] = zc;
    out[3] = s;
    return out;
  }

  fade(z) {
    const k = (z - (FF_CAM - 420)) / 840;
    return Math.max(0.22, Math.min(1, 1.15 - k * 0.95));
  }

  dimFor(n) {
    const hv = this.hover;
    if (!hv || hv === n) return 1;
    return (this.adj.get(hv.id) || FF_EMPTY).has(n.id) ? 1 : 0.3;
  }

  glow(c, rgb, x, y, size, a) {
    if (a <= 0.01 || size < 1) return;
    c.globalAlpha = Math.min(1, a);
    c.drawImage(this.sprite(rgb), x - size / 2, y - size / 2, size, size);
    c.globalAlpha = 1;
  }

  draw() {
    const c = this.ctx, C = this.col, W = this.w, H = this.h;
    const gl = this.glOn;
    this.cyaw = Math.cos(this.yaw); this.syaw = Math.sin(this.yaw);
    this.cpit = Math.cos(this.pitch); this.spit = Math.sin(this.pitch);
    if (gl) this.drawGL();

    c.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    c.globalCompositeOperation = 'source-over';
    if (gl) c.clearRect(0, 0, W, H);
    else { c.fillStyle = ffA(C.bg, 1); c.fillRect(0, 0, W, H); this.drawMesh2D(c); }

    for (const n of this.nodeList) this.proj(n.pos, n.sp);
    const k = this.dark ? 1 : 1.4;
    this.drawEdges(c, k);
    this.drawArcs(c, k);
    this.drawNodes(c);
    this.drawPackets(c);
    this.drawRipples(c);
    this.drawLabels(c);
  }

  /* 2D fallback for the network — same vertex stream, bucketed by alpha so it
     is a handful of strokes rather than thousands. */
  drawMesh2D(c) {
    const D = this.meshData, P = this._p, Q = this._q, C = this.col;
    const tint = this.dark ? C.text2 : C.muted, buckets = [[], [], [], []];
    for (let v = this.meshPts; v + 1 < this.meshPts + this.meshLineVerts; v += 2) {
      const o = v * 7;
      const a = D[o + 3];
      buckets[Math.min(3, (a / 0.1) | 0)].push(o);
    }
    c.lineWidth = 0.6;
    buckets.forEach((list, bi) => {
      if (!list.length) return;
      c.strokeStyle = ffA(tint, (bi + 0.5) * 0.1 * (this.dark ? 0.9 : 1.2));
      c.beginPath();
      for (const o of list) {
        this.proj([D[o], D[o + 1], D[o + 2]], P);
        this.proj([D[o + 7], D[o + 8], D[o + 9]], Q);
        c.moveTo(P[0], P[1]); c.lineTo(Q[0], Q[1]);
      }
      c.stroke();
    });
    c.fillStyle = ffA(tint, 0.4);
    for (let v = 0; v < this.meshPts; v++) {
      const o = v * 7;
      this.proj([D[o], D[o + 1], D[o + 2]], P);
      c.fillRect(P[0] - 0.7, P[1] - 0.7, 1.4, 1.4);
    }
  }

  /* Data edges draw themselves from the older endpoint to the newer one while
     the structure assembles, with a bright tip on the growing end. */
  drawEdges(c, k) {
    const hv = this.hover, C = this.col;
    c.lineCap = 'round';
    for (const e of this.edges) {
      const g = this.grow(e.a, e.b);
      if (g <= 0) continue;
      const first = e.a.born <= e.b.born ? e.a : e.b, other = first === e.a ? e.b : e.a;
      const A = first.sp, B = other.sp;
      let al = e.alpha * k * this.fade((A[2] + B[2]) / 2);
      if (hv) al *= (e.a === hv || e.b === hv) ? 2 : 0.25;
      if (al < 0.01) continue;
      const tx = A[0] + (B[0] - A[0]) * g, ty = A[1] + (B[1] - A[1]) * g;
      c.setLineDash(e.flow ? [] : [2, 4]);
      c.lineWidth = e.lw;
      c.strokeStyle = ffA(e.col, al);
      c.beginPath(); c.moveTo(A[0], A[1]); c.lineTo(tx, ty); c.stroke();
      if (g < 1) {
        c.fillStyle = ffA(C.text, 0.95);
        c.fillRect(tx - 1, ty - 1, 2, 2);
      }
    }
    c.setLineDash([]);
  }

  /* Shared-host arcs bow up toward the core; a point shuttles between the two
     tools: "these two are looking at the same machine". */
  drawArcs(c, k) {
    const P = this._p, C = this.col, hv = this.hover;
    for (const arc of this.arcs) {
      const g = this.grow(arc.a, arc.b);
      if (g <= 0) continue;
      const A = arc.a.pos, B = arc.b.pos;
      const M = [(A[0] + B[0]) / 2 * 0.3, Math.max(A[1], B[1]) + 70, (A[2] + B[2]) / 2 * 0.3];
      const pts = [];
      const n = Math.max(2, Math.round(20 * g));
      for (let i = 0; i <= n; i++) {
        const u = (i / 20), v = 1 - u;
        this.proj([v * v * A[0] + 2 * v * u * M[0] + u * u * B[0],
                   v * v * A[1] + 2 * v * u * M[1] + u * u * B[1],
                   v * v * A[2] + 2 * v * u * M[2] + u * u * B[2]], P);
        pts.push([P[0], P[1], P[2]]);
      }
      let al = 0.35 * k * this.fade(pts[pts.length >> 1][2]);
      if (hv) al *= (arc.a === hv || arc.b === hv) ? 2 : 0.3;
      c.setLineDash([2, 4]);
      c.lineWidth = 0.7;
      c.strokeStyle = ffA(C.accentText, al);
      c.beginPath();
      pts.forEach((q, i) => (i ? c.lineTo(q[0], q[1]) : c.moveTo(q[0], q[1])));
      c.stroke();
      c.setLineDash([]);
      if (g >= 1) {
        const ping = (this.t * 0.3 + arc.ph) % 2;
        const q = pts[Math.round((ping < 1 ? ping : 2 - ping) * (pts.length - 1))];
        c.fillStyle = ffA(C.accentText, 0.9);
        c.fillRect(q[0] - 1, q[1] - 1, 2, 2);
      }
    }
  }

  drawNodes(c) {
    const C = this.col;
    const list = this.nodeList.slice().sort((p, q) => q.sp[2] - p.sp[2]);
    for (const n of list) {
      const ap = this.appear(n);
      if (ap <= 0) continue;
      const [x, y, z, s] = n.sp;
      const a = ap * this.fade(z) * this.dimFor(n);
      const sz = s * (0.55 + 0.45 * ap);       // nodes swell in as they are born
      switch (n.kind) {
        case 'finding': {
          c.fillStyle = ffA(n.col, 0.95 * a);
          c.beginPath(); c.arc(x, y, n.r * sz, 0, FF_TAU); c.fill();
          if (n.fresh > 0) {
            const ph = (this.t * 1.2) % 1;
            c.strokeStyle = ffA(n.col, Math.min(1, n.fresh / 3) * (1 - ph) * 0.8);
            c.lineWidth = 0.8;
            c.beginPath(); c.arc(x, y, n.r * sz + 3 + ph * 10, 0, FF_TAU); c.stroke();
          }
          break;
        }
        case 'tool': {
          c.fillStyle = ffA(C.accentText, a);
          c.beginPath(); c.arc(x, y, 2.6 * sz, 0, FF_TAU); c.fill();
          c.lineWidth = 0.9;
          c.strokeStyle = ffA(C.accentText, 0.75 * a);
          c.beginPath(); c.arc(x, y, (n.r + n.flash * 3) * sz, 0, FF_TAU); c.stroke();
          break;
        }
        case 'asset': {
          c.lineWidth = 0.9;
          c.strokeStyle = ffA(C.text2, 0.85 * a);
          c.beginPath(); c.arc(x, y, n.r * sz, 0, FF_TAU); c.stroke();
          c.fillStyle = ffA(C.text2, 0.85 * a);
          c.fillRect(x - 0.8, y - 0.8, 1.6, 1.6);
          break;
        }
        case 'core': {
          const fl = this.coreFlash;
          this.glow(c, C.accentText, x, y, (30 + 18 * fl) * sz, (0.35 + 0.3 * fl) * a);
          c.fillStyle = ffA(C.text, a);
          c.beginPath(); c.arc(x, y, 3.4 * sz, 0, FF_TAU); c.fill();
          c.lineWidth = 0.9;
          c.strokeStyle = ffA(C.accentText, (0.7 + 0.3 * fl) * a);
          c.beginPath(); c.arc(x, y, n.r * sz, 0, FF_TAU); c.stroke();
          // Two thin bracket arcs turning slowly: a lock-on reticle, not a reactor.
          const r0 = this.t * 0.5;
          c.strokeStyle = ffA(C.text2, 0.5 * a);
          c.beginPath(); c.arc(x, y, (n.r + 7) * sz, r0, r0 + 1.1); c.stroke();
          c.beginPath(); c.arc(x, y, (n.r + 7) * sz, r0 + Math.PI, r0 + Math.PI + 1.1); c.stroke();
          break;
        }
        case 'tech': {
          const S = n.r * sz;
          c.fillStyle = ffA(C.warn, 0.9 * a);
          c.fillRect(x - S / 2, y - S / 2, S, S);
          break;
        }
        case 'out': {
          const col = n.flow ? C.ok : C.muted;
          c.fillStyle = ffA(col, (n.flow ? 0.95 : 0.5) * a);
          c.beginPath(); c.arc(x, y, 2 * sz, 0, FF_TAU); c.fill();
          c.lineWidth = 0.8;
          c.strokeStyle = ffA(col, (n.flow ? 0.7 : 0.35) * a);
          c.beginPath(); c.arc(x, y, (n.r + n.flash * 3) * sz, 0, FF_TAU); c.stroke();
          break;
        }
      }
    }
  }

  /* Packets: a bright point with a thin comet tail in the finding's colour. */
  drawPackets(c) {
    const P = this._p, C = this.col;
    c.lineCap = 'round';
    for (const p of this.packets) {
      this.proj(p.pos, P);
      const hx = P[0], hy = P[1];
      let px = hx, py = hy;
      const n = p.hist.length;
      c.lineWidth = p.live ? 1.6 : p.small ? 0.7 : 1;
      for (let i = n - 2, j = 0; i >= 0; i--, j++) {
        this.proj(p.hist[i], P);
        c.strokeStyle = ffA(p.col, (1 - j / n) * (p.live ? 0.95 : 0.75));
        c.beginPath(); c.moveTo(px, py); c.lineTo(P[0], P[1]); c.stroke();
        px = P[0]; py = P[1];
      }
      if (p.live) this.glow(c, p.col, hx, hy, 14, 0.7);
      const hs = p.live ? 2.4 : p.small ? 1.2 : 1.8;
      c.fillStyle = ffA(C.text, 0.95);
      c.fillRect(hx - hs / 2, hy - hs / 2, hs, hs);
    }
    c.lineCap = 'butt';
  }

  drawRipples(c) {
    for (const r of this.ripples) {
      const age = (this.t - r.t0) / r.dur;
      const [x, y, , s] = r.n.sp;
      c.strokeStyle = ffA(r.col, (1 - age) * (1 - age) * 0.6);
      c.lineWidth = 0.8;
      c.beginPath(); c.arc(x, y, (5 + r.r1 * age) * s, 0, FF_TAU); c.stroke();
    }
  }

  text(c, str, x, y, rgb, a, align) {
    c.textAlign = align || 'center';
    c.lineWidth = 2.5;
    c.strokeStyle = ffA(this.col.bg, 0.75 * a);
    c.strokeText(str, x, y);
    c.fillStyle = ffA(rgb, a);
    c.fillText(str, x, y);
  }

  drawLabels(c) {
    const C = this.col;
    c.textBaseline = 'middle';
    for (const n of this.nodeList) {
      if (n.kind === 'finding') continue;
      const ap = this.appear(n);
      if (ap <= 0) continue;
      const [x, y, z, s] = n.sp;
      const a = ap * this.fade(z) * this.dimFor(n);
      switch (n.kind) {
        case 'tool': {
          c.font = `500 10.5px ${this.mono}`;
          const lbl = n.label, cnt = '  ' + n.n;
          const wl = c.measureText(lbl).width, wc = c.measureText(cnt).width;
          const x0 = x - (wl + wc) / 2, yy = y - n.r * s - 10;
          this.text(c, lbl, x0, yy, C.text, a, 'left');
          this.text(c, cnt, x0 + wl, yy, C.muted, a, 'left');
          break;
        }
        case 'asset':
          c.font = `400 9.5px ${this.mono}`;
          this.text(c, n.label, x, y + n.r * s + 10, C.muted, a);
          break;
        case 'core':
          c.font = `500 10px ${this.mono}`;
          this.text(c, 'FUSION ENGINE', x, y - (n.r + 16) * s, C.text, a);
          c.font = `400 9.5px ${this.mono}`;
          this.text(c, `${this.rows.size} → ${this.d.nClusters != null ? this.d.nClusters : '—'} clusters`,
                    x, y + (n.r + 16) * s, C.accentText, a);
          break;
        case 'tech':
          c.font = `400 9px ${this.mono}`;
          this.text(c, n.label, x + n.r * s + 5, y, C.warn, a * 0.85, 'left');
          break;
        case 'out':
          c.font = `500 9.5px ${this.mono}`;
          this.text(c, n.label, x + n.r * s + 8, y - 5, n.flow ? C.text : C.muted, a, 'left');
          c.font = `400 9px ${this.mono}`;
          this.text(c, n.sub + (n.flow ? '' : ' · idle'), x + n.r * s + 8, y + 7, C.muted, a, 'left');
          break;
      }
    }
  }

  destroy() {
    if (this.dead) return;
    this.dead = true;
    cancelAnimationFrame(this.raf);
    if (this.ro) this.ro.disconnect();
    if (this.onResize) removeEventListener('resize', this.onResize);
    const cv = this.canvas;
    cv.removeEventListener('pointerdown', this.onDown);
    cv.removeEventListener('pointermove', this.onMove);
    cv.removeEventListener('pointerup', this.onUp);
    cv.removeEventListener('pointercancel', this.onUp);
    cv.removeEventListener('pointerleave', this.onLeave);
    if (this.onGLLost) {
      this.glCanvas.removeEventListener('webglcontextlost', this.onGLLost);
      this.glCanvas.removeEventListener('webglcontextrestored', this.onGLRestored);
    }
    // Free the GPU now rather than at GC: browsers cap live WebGL contexts
    // (~16), and every visit to the deck would otherwise leak one.
    if (this.gl) {
      try {
        this.gl.deleteBuffer(this.glp.dust.buf); this.gl.deleteBuffer(this.glp.mesh.buf);
        this.gl.deleteProgram(this.glp.dust.prog); this.gl.deleteProgram(this.glp.mesh.prog);
      } catch {}
      const ext = this.gl.getExtension('WEBGL_lose_context');
      if (ext) ext.loseContext();
      this.gl = null;
    }
    if (FF.inst === this) FF.inst = null;
  }
}

/* Push ring positions apart until no two are closer than minGap (radians),
   keeping each roughly where its data put it. */
function ffSpread(slots, minGap) {
  const n = slots.length;
  if (n < 2) return;
  for (let it = 0; it < 80; it++) {
    slots.forEach(s => { s.ang = ((s.ang % FF_TAU) + FF_TAU) % FF_TAU; });
    slots.sort((p, q) => p.ang - q.ang);
    let moved = false;
    for (let i = 0; i < n; i++) {
      const p = slots[i], q = slots[(i + 1) % n];
      const gap = (q.ang - p.ang) + (i === n - 1 ? FF_TAU : 0);
      if (gap < minGap) {
        const push = (minGap - gap) / 2 + 1e-4;
        p.ang -= push; q.ang += push; moved = true;
      }
    }
    if (!moved) break;
  }
}
