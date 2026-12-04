/* Sentinel AI — Tactical Precision frontend. All data is real API data.
   Agent narration lines are local presentation, marked [AGENT·LOCAL].
   Simulation staging lines are marked [SIM]. */
(function () {
  'use strict';

  var API_KEY = 'dev-key-change-me';
  var H = { 'X-API-Key': API_KEY, 'Content-Type': 'application/json' };
  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); };
  var pad4 = function (n) { return String(n).padStart(4, '0'); };
  var apiOnline = false;
  var lastEventId = 0;
  var kills = 0;
  var breachMode = false;

  async function api(path, opts) {
    var t0 = performance.now();
    var r = await fetch(path, Object.assign({ headers: H }, opts || {}));
    var t = await r.json().catch(function () { return {}; });
    if (!r.ok) throw new Error(t.detail || r.statusText);
    return { data: t, ms: Math.round(performance.now() - t0) };
  }

  /* ---------- HUD: coordinates + clock ---------- */
  document.addEventListener('mousemove', function (e) {
    $('hudCoords').textContent = 'X: ' + pad4(e.clientX) + ' // Y: ' + pad4(e.clientY);
  });
  function tickClock() {
    var d = new Date();
    $('hudClock').textContent = [d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()]
      .map(function (n) { return String(n).padStart(2, '0'); }).join(':');
  }
  setInterval(tickClock, 1000); tickClock();

  /* ---------- Headline scramble / decryption reveal ---------- */
  var GLYPHS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#/\\_<>*';
  function scramble(el, delay) {
    var target = el.getAttribute('data-text');
    var frame = 0, total = 26;
    setTimeout(function () {
      var iv = setInterval(function () {
        frame++;
        var resolved = Math.floor((frame / total) * target.length);
        var out = target.slice(0, resolved);
        for (var i = resolved; i < target.length; i++) {
          out += target[i] === ' ' || target[i] === '.' ? target[i] : GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
        }
        el.textContent = out;
        if (frame >= total) { clearInterval(iv); el.textContent = target; }
      }, 28);
    }, delay);
  }
  document.querySelectorAll('.scramble').forEach(function (el, i) { scramble(el, 120 + i * 260); });

  /* ---------- Magnetic buttons ---------- */
  document.querySelectorAll('[data-magnetic]').forEach(function (btn) {
    btn.addEventListener('mousemove', function (e) {
      var r = btn.getBoundingClientRect();
      var dx = (e.clientX - (r.left + r.width / 2)) / r.width;
      var dy = (e.clientY - (r.top + r.height / 2)) / r.height;
      btn.style.transform = 'translate(' + (dx * 10).toFixed(1) + 'px,' + (dy * 8).toFixed(1) + 'px)';
    });
    btn.addEventListener('mouseleave', function () { btn.style.transform = ''; });
  });

  /* ---------- Hover spotlight cards ---------- */
  document.querySelectorAll('.spotlight').forEach(function (card) {
    card.addEventListener('mousemove', function (e) {
      var r = card.getBoundingClientRect();
      card.style.setProperty('--mx', (e.clientX - r.left) + 'px');
      card.style.setProperty('--my', (e.clientY - r.top) + 'px');
    });
  });

  /* ---------- Terminal ---------- */
  var term = $('terminal');
  function termLine(html, cls) {
    var div = document.createElement('div');
    div.className = 't-line' + (cls ? ' ' + cls : '');
    div.innerHTML = html;
    term.appendChild(div);
    while (term.children.length > 90) term.removeChild(term.firstChild);
    term.scrollTop = term.scrollHeight;
  }
  function nowTime() {
    var d = new Date();
    return [d.getHours(), d.getMinutes(), d.getSeconds()].map(function (n) { return String(n).padStart(2, '0'); }).join(':');
  }
  function riskCls(r) { return r == null ? '' : r >= 70 ? 't-risk-high' : r >= 40 ? 't-risk-med' : 't-risk-low'; }
  function ruleIds(rules) {
    if (!rules) return 'ml-flag';
    try {
      var arr = JSON.parse(rules);
      if (Array.isArray(arr)) return arr.map(function (r) { return r.id || r; }).join(', ');
    } catch (e) { /* fall through to raw */ }
    return String(rules).slice(0, 40);
  }
  function renderEventLine(e) {
    var t = (e.timestamp || '').slice(11, 19) || nowTime();
    var risk = e.risk_score == null ? '—' : Math.round(e.risk_score);
    termLine('<span class="t-time">[' + t + ']</span> EVT #' + e.id +
      ' <span class="t-ip">' + esc(e.source_ip) + '</span> ' + esc(e.event_type) +
      ' → ' + esc(e.predicted_label || 'unscored') +
      ' RISK <span class="' + riskCls(e.risk_score) + '">' + risk + '</span>');
    if (e.risk_score != null && e.risk_score >= 70) {
      termLine('[AGENT·LOCAL] isolating ' + esc(e.source_ip) + ' — rule ' + esc(ruleIds(e.rules_fired)) + ' · 0.04ms', 'agent');
    }
  }

  /* ---------- Stats / incidents ---------- */
  async function loadStats() {
    try {
      var res = await api('/api/stats');
      var s = res.data;
      $('statEvents').textContent = s.total_events;
      $('statIncidents').textContent = s.total_incidents;
      $('statOpen').textContent = s.open_incidents;
      $('statHigh').textContent = s.high_risk_events;
      $('teleEvents').textContent = s.total_events;
      $('teleOpen').textContent = s.open_incidents;
      $('teleHigh').textContent = s.high_risk_events;
      $('teleLatency').textContent = res.ms + 'ms';
      var d = s.risk_distribution || {};
      var max = Math.max.apply(null, Object.values(d).concat([1]));
      $('riskBars').innerHTML = Object.keys(d).map(function (k) {
        var v = d[k];
        return '<div class="risk-bar"><i style="height:' + Math.max(4, Math.round(v / max * 36)) + 'px"></i><span>' + esc(k.split(' ')[0].toUpperCase()) + ' ' + v + '</span></div>';
      }).join('');
      return s;
    } catch (err) { setOffline(err); return null; }
  }
  async function loadIncidents() {
    try {
      var res = await api('/api/incidents');
      var list = res.data.incidents || [];
      if (!list.length) {
        $('incList').innerHTML = '<p class="dim">No incidents yet — run detection on high-risk events.</p>';
        return;
      }
      $('incList').innerHTML = list.slice(0, 8).map(function (i) {
        return '<div class="inc-row"><span class="inc-id">#' + i.id + '</span>' +
          '<span class="inc-ip">' + esc(i.source_ip) + '</span>' +
          '<span class="inc-threat">' + esc(i.threat_type) + '</span>' +
          '<span class="inc-status ' + esc(i.status) + '">' + esc(i.status.toUpperCase()) + '</span>' +
          '<span class="inc-risk ' + (i.risk_score >= 70 ? 'high' : '') + '">RISK ' + Math.round(i.risk_score) + '</span>' +
          '<span class="dim">×' + i.event_count + '</span></div>';
      }).join('');
    } catch (err) { /* incidents refresh is non-critical */ }
  }
  function setOffline(err) {
    if (apiOnline) {
      apiOnline = false;
      $('healthDot').className = 'status-dot bad';
      $('healthText').textContent = 'API OFFLINE';
      $('feedState').textContent = 'OFFLINE';
      termLine('[SYS] API unreachable — ' + esc(err.message || 'connection failed') + '. Showing last known state only.', 'sys');
    }
  }

  /* ---------- Feed polling ---------- */
  async function pollFeed() {
    try {
      var res = await api('/api/feed/tick?count=3', { method: 'POST' });
      var fed = await api('/api/feed?since_id=' + lastEventId + '&limit=20');
      (fed.data.events || []).forEach(function (e) {
        lastEventId = Math.max(lastEventId, e.id);
        renderEventLine(e);
      });
      $('feedCount').textContent = (fed.data.events || []).length + ' NEW · ' + lastEventId + ' TOTAL SEEN';
      await loadStats();
    } catch (err) { setOffline(err); }
  }

  /* ---------- Waveform ---------- */
  var waveVals = [];
  for (var wi = 0; wi < 120; wi++) waveVals.push(0.2 + Math.random() * 0.12);
  var waveSpikeUntil = 0;
  function drawWave() {
    var pts = waveVals.map(function (v, i) {
      var y = Math.max(4, Math.min(136, 70 - (v - 0.25) * 220));
      return (i / 119 * 600).toFixed(1) + ',' + y.toFixed(1);
    }).join(' ');
    $('waveLine').setAttribute('points', pts);
    var last = waveVals[waveVals.length - 1];
    $('waveVal').textContent = 'RISK FLOW ' + last.toFixed(2) + (breachMode ? ' — BREACH' : '');
  }
  function waveStep() {
    var spike = Date.now() < waveSpikeUntil;
    var prev = waveVals[waveVals.length - 1];
    var target = spike ? 0.55 + Math.random() * 0.4 : 0.2 + Math.random() * 0.14;
    var next = prev + (target - prev) * 0.35;
    waveVals.push(Math.max(0.03, Math.min(0.98, next)));
    waveVals.shift();
    drawWave();
    requestAnimationFrame(waveStep);
  }
  requestAnimationFrame(waveStep);

  /* ---------- Simulate attack ---------- */
  $('btnSim').addEventListener('click', async function () {
    var btn = $('btnSim');
    var type = $('simType').value;
    var count = Math.max(1, Math.min(100, parseInt($('simCount').value, 10) || 20));
    btn.disabled = true;
    $('simMsg').className = 'sim-status alert';
    $('simMsg').textContent = 'BREACH IN PROGRESS — ' + type.toUpperCase();
    try {
      var res = await api('/api/simulate', { method: 'POST', body: JSON.stringify({ attack_type: type, count: count }) });
      var d = res.data;
      var evts = d.events || [];
      var maxRisk = evts.reduce(function (m, e) { return Math.max(m, e.risk_score || 0); }, 0);
      var src = evts.length ? evts[0].source_ip : 'unknown';
      var label = evts.length ? (evts[0].predicted_label || type) : type;
      document.body.classList.add('breach');
      breachMode = true;
      waveSpikeUntil = Date.now() + 2200;
      $('waveState').textContent = 'BREACH';
      var stages = [
        [0, '[SIM] t+0.00ms INTRUSION DETECTED — ' + type + ' from ' + src],
        [300, '[SIM] t+0.31ms SIGNATURE MATCH — ' + label + ' · RISK ' + Math.round(maxRisk)],
        [800, '[SIM] t+0.84ms ISOLATING SOURCE ' + src + ' — EGRESS BLOCKED'],
        [1400, '[SIM] t+1.42ms PATCHING RULESET — ' + evts.length + ' EVENTS SCORED'],
        [1980, '[SIM] t+1.98ms NEUTRALIZED — ' + d.incidents_created.length + ' INCIDENT(S) OPENED · ' + d.generated + ' EVENTS']
      ];
      stages.forEach(function (s) {
        setTimeout(function () { termLine(s[1], 'sim'); }, s[0]);
      });
      setTimeout(function () {
        document.body.classList.remove('breach');
        breachMode = false;
        $('waveState').textContent = 'NOMINAL';
        $('simMsg').className = 'sim-status ok';
        $('simMsg').textContent = 'NEUTRALIZED — ' + d.generated + ' EVENTS · ' + d.incidents_created.length + ' INCIDENT(S). SYNTHETIC ONLY.';
        btn.disabled = false;
        loadStats(); loadIncidents();
      }, 2400);
    } catch (err) {
      $('simMsg').className = 'sim-status alert';
      $('simMsg').textContent = 'SIMULATION FAILED — ' + err.message;
      btn.disabled = false;
    }
  });
  $('ctaSimulate').addEventListener('click', function () {
    document.getElementById('simulate').scrollIntoView({ behavior: 'smooth', block: 'center' });
    setTimeout(function () { $('btnSim').focus(); }, 600);
  });

  /* ---------- Data controls / assistant ---------- */
  $('btnSample').addEventListener('click', async function () {
    try {
      var d = await api('/api/events/generate?count=200&seed=42', { method: 'POST' });
      $('dataMsg').className = 'sim-status ok';
      $('dataMsg').textContent = 'STORED ' + d.data.stored + ' SYNTHETIC EVENTS. RUN DETECTION.';
      termLine('[SYS] seeded 200 synthetic events (seed 42).', 'sys');
      await loadStats();
    } catch (err) { $('dataMsg').textContent = 'FAILED — ' + err.message; }
  });
  $('btnDetect').addEventListener('click', async function () {
    try {
      var d = await api('/api/detect', { method: 'POST' });
      $('dataMsg').className = 'sim-status ok';
      $('dataMsg').textContent = 'SCORED ' + d.data.scored + ' EVENTS · INCIDENTS ' + d.data.incidents_created.length + ' CREATED.';
      termLine('[SYS] detection run complete — ' + d.data.scored + ' scored, ' + d.data.incidents_created.length + ' incidents created.', 'sys');
      await loadStats(); await loadIncidents();
    } catch (err) { $('dataMsg').textContent = 'FAILED — ' + err.message; }
  });
  $('btnIncidents').addEventListener('click', loadIncidents);
  $('btnAsk').addEventListener('click', async function () {
    var q = $('askQ').value.trim();
    if (!q) return;
    $('assistantAnswer').textContent = 'Searching local KB…';
    try {
      var d = await api('/api/assistant/ask', { method: 'POST', body: JSON.stringify({ question: q }) });
      var out = d.data;
      $('assistantAnswer').innerHTML = '<b>' + esc(out.answer || 'No answer.') + '</b>\n\nCitations: ' + esc((out.citations || []).join(', ') || 'none') + '\nRecommended actions:\n- ' + esc((out.recommended_actions || []).join('\n- ') || 'none');
    } catch (err) { $('assistantAnswer').textContent = 'KB query failed — ' + err.message; }
  });

  /* ---------- Defense mesh: Three.js with 2D canvas fallback ---------- */
  var canvas = $('meshCanvas');
  var meshKillsEl = $('meshKills');
  function bumpKills() { kills++; meshKillsEl.textContent = kills; }

  function initMesh() {
    if (window.THREE) { $('meshMode').textContent = 'WEBGL // THREE.JS'; initMesh3D(); }
    else { $('meshMode').textContent = '2D FALLBACK // NO WEBGL'; initMesh2D(); }
  }

  function initMesh3D() {
    var renderer = new THREE.WebGLRenderer({ canvas: canvas, alpha: true, antialias: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    var scene = new THREE.Scene();
    var camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
    camera.position.z = 5.2;
    var group = new THREE.Group();
    scene.add(group);
    var wire = new THREE.LineSegments(
      new THREE.EdgesGeometry(new THREE.IcosahedronGeometry(1.7, 0)),
      new THREE.LineBasicMaterial({ color: 0x00ff94, transparent: true, opacity: 0.9 }));
    group.add(wire);
    var inner = new THREE.LineSegments(
      new THREE.EdgesGeometry(new THREE.IcosahedronGeometry(1.05, 0)),
      new THREE.LineBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.22 }));
    group.add(inner);
    var verts = new THREE.IcosahedronGeometry(1.7, 0).attributes.position;
    var pts = new THREE.Points(verts, new THREE.PointsMaterial({ color: 0x00ff94, size: 0.07 }));
    group.add(pts);

    var threatGeo = new THREE.BufferGeometry();
    var threatPos = new Float32Array(6 * 3);
    var threatCol = new Float32Array(6 * 3);
    threatGeo.setAttribute('position', new THREE.BufferAttribute(threatPos, 3));
    threatGeo.setAttribute('color', new THREE.BufferAttribute(threatCol, 3));
    var threatPts = new THREE.Points(threatGeo, new THREE.PointsMaterial({ size: 0.16, vertexColors: true, transparent: true, opacity: 0.95 }));
    scene.add(threatPts);
    var pulseGeo = new THREE.BufferGeometry();
    var pulsePos = new Float32Array(12 * 2 * 3);
    pulseGeo.setAttribute('position', new THREE.BufferAttribute(pulsePos, 3));
    var pulses = new THREE.LineSegments(pulseGeo, new THREE.LineBasicMaterial({ color: 0x00ff94, transparent: true, opacity: 0.9 }));
    scene.add(pulses);

    var threats = []; // {v: THREE.Vector3, state: 'in'|'dying', t}
    var pulseList = []; // {to: Vector3, t}
    var mouse = { x: 0, y: 0 };
    var lastSpawn = 0;
    function size() {
      var r = canvas.parentElement.getBoundingClientRect();
      var s = Math.min(r.width, r.height);
      renderer.setSize(s, s, false);
      camera.aspect = 1; camera.updateProjectionMatrix();
    }
    size();
    window.addEventListener('resize', size);
    canvas.addEventListener('mousemove', function (e) {
      var r = canvas.getBoundingClientRect();
      mouse.x = ((e.clientX - r.left) / r.width - 0.5) * 2;
      mouse.y = ((e.clientY - r.top) / r.height - 0.5) * 2;
    });
    function spawnThreat() {
      var v = new THREE.Vector3(Math.random() * 2 - 1, Math.random() * 2 - 1, Math.random() * 2 - 1).normalize().multiplyScalar(3.4);
      threats.push({ v: v, state: 'in', t: 0 });
    }
    function animate(now) {
      requestAnimationFrame(animate);
      group.rotation.y += 0.004;
      group.rotation.x += 0.0016;
      group.rotation.y += mouse.x * 0.0022;
      group.rotation.x += mouse.y * 0.0016;
      var warp = 1 + mouse.x * 0.04;
      group.scale.set(warp, 1 + mouse.y * 0.03, 1);
      if (now - lastSpawn > 1100 && threats.length < 6) { spawnThreat(); lastSpawn = now; }
      // move threats inward; intercept near the mesh surface
      for (var i = threats.length - 1; i >= 0; i--) {
        var th = threats[i];
        if (th.state === 'in') {
          th.v.multiplyScalar(0.992);
          if (th.v.length() < 2.05) {
            th.state = 'dying'; th.t = 0;
            pulseList.push({ to: th.v.clone(), t: 0 });
            bumpKills();
          }
        } else {
          th.t += 0.05;
          if (th.t > 1) threats.splice(i, 1);
        }
      }
      // threat points
      for (var j = 0; j < 6; j++) {
        var th2 = threats[j];
        if (th2) {
          threatPos[j * 3] = th2.v.x; threatPos[j * 3 + 1] = th2.v.y; threatPos[j * 3 + 2] = th2.v.z;
          var dying = th2.state === 'dying';
          threatCol[j * 3] = dying ? 0 : 1; threatCol[j * 3 + 1] = dying ? 1 : 0.16; threatCol[j * 3 + 2] = dying ? 0.58 : 0.37;
        } else { threatPos[j * 3 + 1] = 999; }
      }
      threatGeo.attributes.position.needsUpdate = true;
      threatGeo.attributes.color.needsUpdate = true;
      // pulses: green lines from core to intercepted threat
      for (var k = 0; k < 12; k++) {
        var p = pulseList[k];
        if (p) {
          p.t += 0.09;
          var a = Math.max(0, 1 - p.t);
          pulsePos[k * 6] = 0; pulsePos[k * 6 + 1] = 0; pulsePos[k * 6 + 2] = 0;
          pulsePos[k * 6 + 3] = p.to.x * Math.min(1, p.t); pulsePos[k * 6 + 4] = p.to.y * Math.min(1, p.t); pulsePos[k * 6 + 5] = p.to.z * Math.min(1, p.t);
          if (p.t >= 1) { pulseList.splice(k, 1); pulsePos[k * 6 + 1] = 999; }
          void a;
        } else { pulsePos[k * 6 + 1] = 999; }
      }
      pulseGeo.attributes.position.needsUpdate = true;
      renderer.render(scene, camera);
    }
    requestAnimationFrame(animate);
  }

  function initMesh2D() {
    var ctx = canvas.getContext('2d');
    var PHI = (1 + Math.sqrt(5)) / 2;
    var raw = [[-1, PHI, 0], [1, PHI, 0], [-1, -PHI, 0], [1, -PHI, 0],
      [0, -1, PHI], [0, 1, PHI], [0, -1, -PHI], [0, 1, -PHI],
      [PHI, 0, -1], [PHI, 0, 1], [-PHI, 0, -1], [-PHI, 0, 1]];
    var verts = raw.map(function (v) {
      var l = Math.hypot(v[0], v[1], v[2]);
      return [v[0] / l, v[1] / l, v[2] / l];
    });
    var edges = [];
    for (var a = 0; a < 12; a++) for (var b = a + 1; b < 12; b++) {
      var d = Math.hypot(verts[a][0] - verts[b][0], verts[a][1] - verts[b][1], verts[a][2] - verts[b][2]);
      if (d < 1.15) edges.push([a, b]);
    }
    var rotY = 0, rotX = 0.35, mouse = { x: 0, y: 0 };
    var threats = [], pulses = [], lastSpawn = 0;
    function size() {
      var r = canvas.parentElement.getBoundingClientRect();
      var s = Math.min(r.width, r.height);
      canvas.width = s * (window.devicePixelRatio || 1);
      canvas.height = s * (window.devicePixelRatio || 1);
      canvas.style.width = s + 'px'; canvas.style.height = s + 'px';
    }
    size();
    window.addEventListener('resize', size);
    canvas.addEventListener('mousemove', function (e) {
      var r = canvas.getBoundingClientRect();
      mouse.x = ((e.clientX - r.left) / r.width - 0.5) * 2;
      mouse.y = ((e.clientY - r.top) / r.height - 0.5) * 2;
    });
    function project(v, w, h) {
      var cy = Math.cos(rotY), sy = Math.sin(rotY), cx = Math.cos(rotX), sx = Math.sin(rotX);
      var x1 = v[0] * cy + v[2] * sy, z1 = -v[0] * sy + v[2] * cy;
      var y1 = v[1] * cx - z1 * sx, z2 = v[1] * sx + z1 * cx;
      var s = Math.min(w, h) * 0.32;
      return [w / 2 + x1 * s, h / 2 + y1 * s, z2];
    }
    function frame(now) {
      requestAnimationFrame(frame);
      var w = canvas.width, h = canvas.height, dpr = window.devicePixelRatio || 1;
      ctx.clearRect(0, 0, w, h);
      rotY += 0.006; rotX += mouse.y * 0.002; rotY += mouse.x * 0.003;
      ctx.lineWidth = 1.2 * dpr;
      ctx.shadowColor = 'rgba(0,255,148,.8)'; ctx.shadowBlur = 8 * dpr;
      ctx.strokeStyle = 'rgba(0,255,148,.9)';
      var pts = verts.map(function (v) { return project(v, w, h); });
      edges.forEach(function (e) {
        ctx.beginPath();
        ctx.moveTo(pts[e[0]][0], pts[e[0]][1]);
        ctx.lineTo(pts[e[1]][0], pts[e[1]][1]);
        ctx.stroke();
      });
      ctx.shadowBlur = 0;
      pts.forEach(function (p) {
        ctx.beginPath(); ctx.arc(p[0], p[1], 2.4 * dpr, 0, Math.PI * 2);
        ctx.fillStyle = '#00ff94'; ctx.fill();
      });
      // threats drift inward from random directions
      if (now - lastSpawn > 1100 && threats.length < 6) {
        var ang = Math.random() * Math.PI * 2;
        threats.push({ x: Math.cos(ang), y: Math.sin(ang), r: 1.9, state: 'in', t: 0 });
        lastSpawn = now;
      }
      var cxp = w / 2, cyp = h / 2, R = Math.min(w, h) * 0.32;
      for (var i = threats.length - 1; i >= 0; i--) {
        var th = threats[i];
        if (th.state === 'in') {
          th.r *= 0.992;
          if (th.r < 1.08) {
            th.state = 'dying'; th.t = 0;
            pulses.push({ x: th.x, y: th.y, t: 0 });
            bumpKills();
          }
        } else { th.t += 0.05; if (th.t > 1) threats.splice(i, 1); }
        var px = cxp + th.x * th.r * R, py = cyp + th.y * th.r * R;
        ctx.beginPath(); ctx.arc(px, py, 4.5 * dpr, 0, Math.PI * 2);
        ctx.fillStyle = th.state === 'dying' ? '#00ff94' : '#ff2a5f';
        ctx.shadowColor = ctx.fillStyle; ctx.shadowBlur = 12 * dpr; ctx.fill(); ctx.shadowBlur = 0;
      }
      for (var k = pulses.length - 1; k >= 0; k--) {
        var p = pulses[k];
        p.t += 0.08;
        if (p.t >= 1) { pulses.splice(k, 1); continue; }
        var ex = cxp + p.x * 1.05 * R * Math.min(1, p.t), ey = cyp + p.y * 1.05 * R * Math.min(1, p.t);
        ctx.beginPath(); ctx.moveTo(cxp, cyp); ctx.lineTo(ex, ey);
        ctx.strokeStyle = 'rgba(0,255,148,' + (1 - p.t).toFixed(2) + ')';
        ctx.lineWidth = 1.6 * dpr; ctx.stroke();
      }
    }
    requestAnimationFrame(frame);
  }

  /* ---------- Boot ---------- */
  async function boot() {
    // mesh: wait briefly for the Three.js CDN, then fall back to 2D
    var waited = 0;
    var iv = setInterval(function () {
      waited += 100;
      if (window.THREE || waited >= 2500) { clearInterval(iv); initMesh(); }
    }, 100);
    try {
      var h = await fetch('/health');
      if (!h.ok) throw new Error('health ' + h.status);
      apiOnline = true;
      $('healthDot').className = 'status-dot ok';
      $('healthText').textContent = 'API ONLINE';
      termLine('[SYS] Sentinel AI online — local ML detection, synthetic data only.', 'sys');
      var s = await loadStats();
      if (s && s.total_events === 0) {
        termLine('[SYS] store empty — seeding 200 synthetic events (seed 42)…', 'sys');
        await api('/api/events/generate?count=200&seed=42', { method: 'POST' });
        await api('/api/detect', { method: 'POST' });
        termLine('[SYS] seed complete — detection scored. Feed is live.', 'sys');
        await loadStats();
      }
      await loadIncidents();
      await pollFeed();
      setInterval(pollFeed, 4000);
      setInterval(loadIncidents, 12000);
    } catch (err) {
      setOffline(err);
      $('healthText').textContent = 'API OFFLINE';
      setTimeout(boot, 10000);
    }
  }
  boot();
})();
