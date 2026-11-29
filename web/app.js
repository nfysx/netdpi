/* NetDPI 前端：原生 JS，无任何外部依赖 */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const MAX_PACKETS = 900;
  const RENDER_PACKETS = 260;

  const state = {
    view: 'dash',
    packets: [],
    alerts: [],
    flows: [],
    stats: null,
    status: null,
    search: '',
    proto: 'all',
    flowSearch: '',
    alertSev: 'all',
    wsOpen: false,
    detailNo: null,
    lastAnalysis: null,
    lastError: '',
    lastErrorAt: 0,
    uploadPath: '',
    uploadName: '',
    queryHits: [],
    queryInfo: '',
    queryExpr: ''
  };

  // ----------------------------------------------------------- 工具函数

  const pad = (n, w = 2) => String(n).padStart(w, '0');

  function timeOf(ms) {
    const d = new Date(ms);
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
  }

  function shortTime(ms) {
    const d = new Date(ms);
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function humanBytes(v) {
    v = Number(v) || 0;
    if (v < 1024) return v + ' B';
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1, d = v;
    while (d >= 1024 && i < u.length - 1) { d /= 1024; i++; }
    return d.toFixed(2) + ' ' + u[i];
  }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function protoChip(p) {
    const k = String(p || '').toUpperCase();
    let cls = 'other';
    if (k === 'TCP') cls = 'tcp';
    else if (k === 'UDP') cls = 'udp';
    else if (k.startsWith('ICMP')) cls = 'icmp';
    else if (k === 'ARP') cls = 'arp';
    return `<span class="chip ${cls}">${esc(p || '?')}</span>`;
  }

  function appChip(a) {
    if (!a || a === 'TCP' || a === 'UDP' || a === 'DATA' || a === 'IP') return '';
    return `<span class="chip app">${esc(a)}</span>`;
  }

  function addr(ip, port) {
    return port ? `${esc(ip)}:${port}` : esc(ip);
  }

  async function api(path, opts) {
    const res = await fetch(path, Object.assign({ headers: { 'Content-Type': 'application/json' } }, opts));
    const text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { error: text || ('HTTP ' + res.status) }; }
  }

  // ----------------------------------------------------------- 启动

  async function boot() {
    bindUi();
    connectWs();
    deepLink();
    try {
      const ov = await api('/api/overview');
      if (ov.error) { notice(ov.error, true); return; }
      state.status = ov.status;
      state.stats = ov.stats;
      state.packets = (ov.packets || []).slice();
      state.flows = ov.flows || [];
      state.alerts = (ov.alerts || []).slice().reverse();
      fillInterfaces(ov.interfaces || []);
      syncModeUi();
      renderAll();
      if (!ov.captureTool) {
        notice('未检测到 dumpcap / tcpdump：实时抓包不可用，pcap 文件回放不受影响。', true);
      }
    } catch (e) {
      notice('无法连接后端：' + e.message, true);
    }
    setInterval(refreshFlows, 2500);
  }

  function fillInterfaces(list) {
    const sel = $('iface');
    sel.innerHTML = '';
    if (!list.length) {
      sel.innerHTML = '<option value="">（未安装抓包工具）</option>';
      return;
    }
    list.forEach((it, i) => {
      const o = document.createElement('option');
      o.value = it.index || String(i + 1);
      o.textContent = `${it.index}. ${it.name}`;
      if ((it.name || '').includes('以太网') || (it.name || '').toLowerCase().includes('eth')) o.selected = true;
      sel.appendChild(o);
    });
  }

  function connectWs() {
    const url = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws';
    let ws;
    try { ws = new WebSocket(url); } catch (e) { setTimeout(connectWs, 2000); return; }
    ws.onopen = () => { state.wsOpen = true; updateLive(); };
    ws.onclose = () => { state.wsOpen = false; updateLive(); setTimeout(connectWs, 1500); };
    ws.onerror = () => { state.wsOpen = false; updateLive(); };
    ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch (e) { return; }
      if (msg.t === 'packets' && Array.isArray(msg.d)) {
        for (const p of msg.d) state.packets.unshift(p);
        if (state.packets.length > MAX_PACKETS) state.packets.length = MAX_PACKETS;
        schedule();
      } else if (msg.t === 'alert' && msg.d) {
        state.alerts.unshift(msg.d);
        if (state.alerts.length > 300) state.alerts.length = 300;
        schedule();
      } else if (msg.t === 'tick' && msg.d) {
        state.status = msg.d.status;
        state.stats = msg.d.stats;
        schedule();
      }
    };
  }

  function updateLive() {
    const dot = $('liveDot');
    const st = $('sideStatus');
    if (!state.wsOpen) { dot.className = 'dot'; st.textContent = '与后端断开，重连中…'; return; }
    if (state.status && state.status.running) {
      dot.className = 'dot on';
      st.textContent = '实时监测中 · ' + (state.status.source || '');
    } else {
      dot.className = 'dot';
      st.textContent = '已连接 · 未抓包';
    }
  }

  async function refreshFlows() {
    if (!state.status || !state.status.running) return;
    const r = await api('/api/flows?limit=200');
    if (Array.isArray(r)) { state.flows = r; schedule(); }
  }

  /** 支持 #q=表达式、#v=页面、#p=报文号、#a=第 n 条告警 的深链。 */
  function deepLink() {
    const h = location.hash || '';
    let m = h.match(/^#q=(.*)$/);
    if (m) {
      switchView('query');
      $('queryInput').value = decodeURIComponent(m[1]);
      runQuery();
      return;
    }
    m = h.match(/^#p=(\d+)$/);
    if (m) { showDetail(Number(m[1])); return; }
    m = h.match(/^#a=(\d+)$/);
    if (m) { openAlertAnalysis(Number(m[1])); return; }
    m = h.match(/^#v=([a-z]+)$/);
    if (m) switchView(m[1]);
  }

  /** 打开第 n 条（从新到旧）告警的预分析，供深链与演示使用。 */
  async function openAlertAnalysis(n) {
    const list = await api('/api/alerts?limit=200');
    const arr = Array.isArray(list) ? list : (list.alerts || []);
    switchView('alerts');
    const a = arr[Math.max(0, Math.min(arr.length - 1, n - 1))];
    if (!a) { notice('还没有告警可分析', true); return; }
    showAnalysis({ no: a.packetNo || 0, flow: a.flowKey || '' });
  }

  function switchView(name) {
    state.view = name;
    document.querySelectorAll('#nav button').forEach((x) => x.classList.toggle('active', x.dataset.view === name));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + name));
    if (name === 'help') renderOffense();
  }

  // ----------------------------------------------------------- UI 绑定

  function bindUi() {
    $('nav').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-view]');
      if (!b) return;
      switchView(b.dataset.view);
      schedule();
    });
    window.addEventListener('hashchange', deepLink);

    $('mode').addEventListener('change', () => {
      const m = $('mode').value;
      syncFileWrap(m);
    });

    $('file').addEventListener('change', (e) => {
      const f = e.target.files && e.target.files[0];
      if (f) uploadPcap(f);
    });

    $('btnSampleFile').addEventListener('click', () => {
      state.uploadPath = 'samples/demo.pcap';
      state.uploadName = 'demo.pcap（内置样例）';
      showFileInfo('使用内置样例 samples/demo.pcap，无需上传');
    });

    $('btnStart').addEventListener('click', startCapture);
    $('btnStop').addEventListener('click', async () => {
      const r = await api('/api/stop', { method: 'POST', body: '{}' });
      if (r.error) notice(r.error, true);
      if (r.status) state.status = r.status;
      else if (r.running !== undefined) state.status = r;
      schedule();
    });
    $('btnClear').addEventListener('click', async () => {
      await api('/api/clear', { method: 'POST', body: '{}' });
      state.packets = [];
      state.alerts = [];
      state.flows = [];
      schedule();
    });

    $('pktSearch').addEventListener('input', (e) => { state.search = e.target.value.trim().toLowerCase(); schedule(); });
    $('pktProto').addEventListener('change', (e) => { state.proto = e.target.value; schedule(); });
    $('flowSearch').addEventListener('input', (e) => { state.flowSearch = e.target.value.trim().toLowerCase(); schedule(); });
    $('alertSev').addEventListener('change', (e) => { state.alertSev = e.target.value; schedule(); });

    // 模糊查询
    $('queryHelp').textContent = '语法：keyword ｜ "带 空格" ｜ ~"相似文本" ｜ re:"正则" ｜ hex:16 03 ?? 01 ｜ '
      + 'ip:10.0.0.0/24 ｜ host:*.example.com ｜ port:443 ｜ proto:tcp ｜ app:TLS ｜ flags:SYN ｜ len>1000 ｜ entropy>7.2 ｜ -排除 ｜ or';
    const EXAMPLES = ['hex:16 03 01', 'host:*.demo-lab.test', 'entropy>7.2', '~"GET /admin"',
      'ip:10.0.0.0/24 and port:443', 'app:TLS -port:80', 'port:53', '~"password="'];
    $('queryExamples').innerHTML = EXAMPLES.map((x) =>
      `<button class="btn" data-expr="${esc(x)}">${esc(x)}</button>`).join('');
    $('queryExamples').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-expr]');
      if (!b) return;
      $('queryInput').value = b.dataset.expr;
      runQuery();
    });
    $('btnQuery').addEventListener('click', runQuery);
    $('queryInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') runQuery(); });

    // 预分析：统一的委托处理（告警卡片、抽屉按钮、相关报文行）
    document.addEventListener('click', (e) => {
      const copyBtn = e.target.closest('#btnCopyAna');
      if (copyBtn) { copyAnalysis(); return; }
      const tk = e.target.closest('[data-view-packet]');
      if (tk) { showDetail(Number(tk.dataset.viewPacket)); return; }
      const rel = e.target.closest('[data-rel-no]');
      if (rel) { showDetail(Number(rel.dataset.relNo)); return; }
      const ana = e.target.closest('[data-ana-no],[data-ana-flow]');
      if (ana) {
        showAnalysis({ no: Number(ana.dataset.anaNo || 0), flow: ana.dataset.anaFlow || '' });
        return;
      }
      const offStart = e.target.closest('[data-off-start]');
      if (offStart) { offenseAction(offStart.dataset.offStart, 'start'); return; }
      const offStop = e.target.closest('[data-off-stop]');
      if (offStop) { offenseAction(offStop.dataset.offStop, 'stop'); }
    });

    $('pktRows').addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-no]');
      if (tr) showDetail(Number(tr.dataset.no));
    });
    $('queryRows').addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-no]');
      if (tr) showDetail(Number(tr.dataset.no));
    });
    $('drawerClose').addEventListener('click', () => { $('drawer').classList.remove('open'); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') $('drawer').classList.remove('open'); });
    window.addEventListener('resize', () => schedule());
  }

  async function startCapture() {
    const mode = $('mode').value;
    if (mode === 'file' && !state.uploadPath) {
      notice('请先选择一个 .pcap / .pcapng 文件上传，或点「用样例」回放内置样本', true);
      return;
    }
    const body = {
      mode,
      iface: $('iface').value || '',
      filter: $('filter').value || '',
      file: state.uploadPath || ''
    };
    const r = await api('/api/start', { method: 'POST', body: JSON.stringify(body) });
    if (r.error) { notice(r.error, true); return; }
    state.status = r;
    syncModeUi();
    notice('');
    updateLive();
    schedule();
  }

  /** 让顶栏的数据源下拉与后端实际模式保持一致（例如通过命令行 --mode file 启动时）。 */
  function syncModeUi() {
    const s = state.status || {};
    const m = s.mode || 'live';
    $('mode').value = m;
    syncFileWrap(m);
    if (m === 'file' && s.file) {
      state.uploadPath = s.file;
      showFileInfo('服务端当前文件：' + baseName(s.file));
    }
    if (m === 'live' && s.iface) {
      const opt = Array.from($('iface').options).find((o) => o.value === String(s.iface));
      if (opt) $('iface').value = opt.value;
    }
  }

  function syncFileWrap(mode) {
    const isFile = mode === 'file';
    $('ifaceWrap').hidden = mode !== 'live';
    $('fileWrap').hidden = !isFile;
    $('btnSampleFile').hidden = !isFile;
    if (!isFile) $('fileInfo').hidden = true;
  }

  function baseName(p) {
    return String(p || '').replace(/\\/g, '/').split('/').pop();
  }

  function showFileInfo(text) {
    const el = $('fileInfo');
    el.hidden = false;
    el.textContent = text;
  }

  /** 上传 pcap / pcapng：用 XHR 拿进度，成功后把服务端路径记到 state.uploadPath。 */
  function uploadPcap(file) {
    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.pcap') && !lower.endsWith('.pcapng')) {
      notice('只支持 .pcap / .pcapng 文件', true);
      return;
    }
    showFileInfo('上传中 0% · ' + file.name + '（' + fmtSize(file.size) + '）');
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/upload?name=' + encodeURIComponent(file.name));
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) {
        const pct = Math.round((e.loaded / e.total) * 100);
        showFileInfo('上传中 ' + pct + '% · ' + file.name + '（' + fmtSize(file.size) + '）');
      }
    };
    xhr.onload = () => {
      let r = {};
      try { r = JSON.parse(xhr.responseText || '{}'); } catch (err) { r = { error: '返回不是 JSON' }; }
      if (xhr.status !== 200 || r.error) {
        showFileInfo('上传失败：' + (r.error || ('HTTP ' + xhr.status)));
        notice(r.error || ('上传失败 HTTP ' + xhr.status), true);
        return;
      }
      state.uploadPath = r.file;
      state.uploadName = r.name;
      showFileInfo('已上传：' + r.name + '（' + fmtSize(r.size) + '，' + r.format + '）');
      notice('');
    };
    xhr.onerror = () => {
      showFileInfo('上传失败：网络错误');
      notice('上传失败：网络错误', true);
    };
    xhr.send(file);
  }

  function fmtSize(n) {
    if (!n && n !== 0) return '-';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1024 / 1024).toFixed(1) + ' MB';
  }

  // ----------------------------------------------------------- 渲染调度

  let pending = false;
  function schedule() {
    if (pending) return;
    pending = true;
    requestAnimationFrame(() => { pending = false; renderAll(); });
  }

  function renderAll() {
    renderKpis();
    updateLive();
    renderNotice();
    if (state.view === 'dash') { renderChart(); renderAppBars(); renderTalkers(); renderDashAlerts(); }
    else if (state.view === 'packets') renderPackets();
    else if (state.view === 'flows') renderFlows();
    else if (state.view === 'dpi') renderDpi();
    else if (state.view === 'query') renderQuery();
    else if (state.view === 'alerts') renderAlertList();
  }

  function renderKpis() {
    const s = state.status || {};
    const st = state.stats || {};
    const pps = (s.pps || 0).toFixed(0);
    $('kpis').innerHTML = [
      kpi(humanBytes(st.bytes), '总流量'),
      kpi((st.packets || 0).toLocaleString(), '报文数'),
      kpi(pps + ' pps', '当前速率'),
      kpi((s.flows || 0).toLocaleString(), '会话数'),
      kpi((s.alerts || 0).toLocaleString(), '告警')
    ].join('');
  }

  function kpi(v, label) {
    return `<div class="kpi"><b>${esc(v)}</b><span>${esc(label)}</span></div>`;
  }

  function renderNotice() {
    const s = state.status || {};
    const box = $('dashNotice');
    if (s.error) { box.innerHTML = `<div class="notice warn">${esc(s.error)}</div>`; return; }
    if (s.running) {
      box.innerHTML = `<div class="notice">正在采集：${esc(s.source || '')} · 状态 ${esc(s.status || '')}` +
        `${s.filter ? ' · 过滤 ' + esc(s.filter) : ''} · 缓冲区 ${s.buffer} 条${s.dropped ? '（已丢弃 ' + s.dropped + '）' : ''}` +
        `${s.errors ? ' · 解析异常 ' + s.errors + ' 条' : ''}</div>`;
    } else {
      box.innerHTML = `<div class="notice warn">当前未抓包：选“实时网卡”后点“开始抓包”（需要管理员权限），` +
        `或把数据源切到“pcap 文件回放”。` +
        `${s.hasCaptureTool === false ? '（未检测到 dumpcap / tcpdump，实时抓包不可用）' : ''}</div>`;
    }
  }

  // ----------------------------------------------------------- 图表

  function renderChart() {
    const canvas = $('chart');
    if (!canvas) return;
    const series = (state.stats && state.stats.series) || [];
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 600;
    const h = 150;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const padL = 34, padR = 8, padT = 10, padB = 18;
    const iw = Math.max(10, w - padL - padR), ih = Math.max(10, h - padT - padB);

    ctx.strokeStyle = '#16202f';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = padT + (ih * i) / 4;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
    }

    const maxB = Math.max(1, ...series.map((s) => s.b || 0));
    const maxP = Math.max(1, ...series.map((s) => s.p || 0));

    // 字节面积
    if (series.length > 1) {
      const grad = ctx.createLinearGradient(0, padT, 0, padT + ih);
      grad.addColorStop(0, 'rgba(167,139,250,.35)');
      grad.addColorStop(1, 'rgba(167,139,250,.02)');
      ctx.beginPath();
      series.forEach((s, i) => {
        const x = padL + (iw * i) / (series.length - 1);
        const y = padT + ih - (ih * (s.b || 0)) / maxB;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.lineTo(padL + iw, padT + ih);
      ctx.lineTo(padL, padT + ih);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();

      // 包速率折线
      ctx.beginPath();
      series.forEach((s, i) => {
        const x = padL + (iw * i) / (series.length - 1);
        const y = padT + ih - (ih * (s.p || 0)) / maxP;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = '#22d3ee';
      ctx.lineWidth = 1.6;
      ctx.stroke();
    }

    ctx.fillStyle = '#64748b';
    ctx.font = '9px ui-monospace, monospace';
    ctx.fillText(String(maxP), 2, padT + 8);
    ctx.fillText('0', 18, padT + ih);
    ctx.fillText('60s 前', padL, h - 4);
    ctx.fillText('现在', w - 34, h - 4);
    const last = series[series.length - 1] || { p: 0, b: 0 };
    $('rateTag').textContent = `${last.p || 0} pps · ${humanBytes(last.b || 0)}/s`;
  }

  function barsHtml(list) {
    if (!list || !list.length) return '<div class="empty">暂无数据</div>';
    const max = Math.max(1, ...list.map((x) => x.bytes || x.count || 0));
    return '<div class="bars">' + list.map((x) => {
      const v = x.bytes || x.count || 0;
      const pct = Math.max(2, Math.round((v / max) * 100));
      return `<div class="bar-row"><span class="nm" title="${esc(x.name)}">${esc(x.name)}</span>` +
        `<span class="track"><span class="fill" style="width:${pct}%"></span></span>` +
        `<span class="val">${esc(x.size || x.count + ' 包')}</span></div>`;
    }).join('') + '</div>';
  }

  function renderAppBars() {
    const st = state.stats || {};
    $('appBars').innerHTML = barsHtml(st.byApp || st.byProto);
  }

  function renderTalkers() {
    const list = (state.stats && state.stats.topTalkers) || [];
    const tb = $('talkers');
    if (!list.length) { tb.innerHTML = '<tr><td colspan="4" class="empty">暂无数据</td></tr>'; return; }
    tb.innerHTML = list.map((t) =>
      `<tr><td>${esc(t.ip)}</td><td>${t.pkts}</td><td>${esc(t.inSize)}</td><td>${esc(t.outSize)}</td></tr>`
    ).join('');
  }

  function alertCard(a) {
    const sev = a.severity || 'low';
    const label = sev === 'high' ? '高危' : sev === 'medium' ? '中危' : '低危';
    const focus = a.packetNo ? `data-ana-no="${a.packetNo}"` : `data-ana-flow="${esc(a.flowKey || '')}"`;
    return `<div class="alert ${esc(sev)}">
      <div class="hd"><span class="chip ${esc(sev)}">${label}</span>
        <b>${esc(a.title || a.rule)}</b>
        <span class="muted mono">${esc(a.rule || '')}</span>
        <time>${timeOf(a.ts)}</time></div>
      <div class="dt">${esc(a.detail || '')}</div>
      <div class="actions">
        <button class="btn primary" ${focus}>展开分析</button>
        ${a.packetNo ? `<button class="btn" data-view-packet="${a.packetNo}">查看报文 #${a.packetNo}</button>` : ''}
      </div>
    </div>`;
  }

  function renderDashAlerts() {
    const list = state.alerts.slice(0, 5);
    $('dashAlerts').innerHTML = list.length ? list.map(alertCard).join('') : '<div class="empty">暂无告警</div>';
    $('alertCountTag').textContent = String(state.alerts.length);
  }

  // ----------------------------------------------------------- 数据包

  function matchPacket(p) {
    if (state.proto !== 'all') {
      const k = state.proto.toLowerCase();
      if (String(p.proto).toLowerCase() !== k && String(p.app).toLowerCase() !== k) return false;
    }
    if (!state.search) return true;
    const hay = [p.src, p.dst, p.sport, p.dport, p.proto, p.app, p.info, p.flags].join(' ').toLowerCase();
    return hay.includes(state.search);
  }

  function renderPackets() {
    const rows = [];
    let shown = 0;
    for (const p of state.packets) {
      if (!matchPacket(p)) continue;
      shown++;
      if (rows.length >= RENDER_PACKETS) continue;
      rows.push(`<tr class="clickable" data-no="${p.no}">
        <td class="muted">${p.no}</td>
        <td class="muted">${shortTime(p.ts)}</td>
        <td>${addr(p.src, p.sport)}</td>
        <td>${addr(p.dst, p.dport)}</td>
        <td>${protoChip(p.proto)}</td>
        <td>${appChip(p.app)}</td>
        <td>${p.len}</td>
        <td class="wrap">${esc(p.info || '')}</td>
      </tr>`);
    }
    $('pktRows').innerHTML = rows.length ? rows.join('')
      : '<tr><td colspan="8" class="empty">暂无报文，点击"开始抓包"</td></tr>';
    $('pktCount').textContent = `${shown} 条（显示前 ${Math.min(shown, RENDER_PACKETS)} 条）`;
  }

  async function showDetail(no) {
    state.detailNo = no;
    const d = await api('/api/packet?no=' + no);
    const drawer = $('drawer');
    const body = $('drawerBody');
    $('drawerTitle').textContent = `报文 #${no} · ${d.proto || ''} ${d.app || ''}`;
    if (d.error) {
      body.innerHTML = `<div class="notice warn">${esc(d.error)}</div>`;
    } else {
      const kv = [];
      const add = (k, v) => { if (v !== '' && v !== null && v !== undefined && v !== -1) kv.push(`<div class="k">${k}</div><div class="v">${esc(v)}</div>`); };
      add('时间', timeOf(d.ts));
      add('长度', d.len + ' 字节（捕获 ' + d.capLen + '）');
      add('链路层', d.link);
      add('源 MAC', d.ethSrc);
      add('目的 MAC', d.ethDst);
      add('VLAN', d.vlan);
      add('IP 版本', d.ipVersion);
      add('源地址', d.src + (d.sport ? ':' + d.sport : ''));
      add('目的地址', d.dst + (d.dport ? ':' + d.dport : ''));
      add('传输层', d.proto);
      add('TTL / Hop', d.ttl);
      add('TCP 标志', d.flags);
      add('Seq / Ack', d.proto === 'TCP' ? d.seq + ' / ' + d.ack : '');
      add('窗口', d.window);
      add('TCP 头长', d.tcpHeaderLen);
      add('UDP 长度', d.udpLen);
      add('ICMP 类型', d.icmpType);
      add('载荷长度', d.payloadLen + (d.payloadTruncated ? '（截断）' : ''));
      add('应用层', d.app);
      add('会话键', d.flowKey);

      const findings = (d.findings || []).map((f) => `<div class="finding">${esc(f)}</div>`).join('')
        || '<div class="empty">无 DPI 结论</div>';

      const dpiRows = Object.entries(d.dpi || {}).map(([k, v]) =>
        `<div class="k">${esc(k)}</div><div class="v">${esc(typeof v === 'object' ? JSON.stringify(v) : v)}</div>`).join('');

      body.innerHTML = `
        <div class="kv">${kv.join('')}</div>
        <div>
          <h3 style="font-size:12px;margin:0 0 8px;color:#cbd5e1">DPI 检测结论</h3>
          <div class="findings">${findings}</div>
        </div>
        <div>
          <h3 style="font-size:12px;margin:0 0 8px;color:#cbd5e1">DPI 结构化字段</h3>
          <div class="kv">${dpiRows || '<div class="k">-</div><div class="v">无</div>'}</div>
        </div>
        <div>
          <h3 style="font-size:12px;margin:0 0 8px;color:#cbd5e1">载荷 ${d.payloadTruncated ? '（截断）' : ''}</h3>
          <div class="hexdump">${hexdump(d.hex, d.ascii)}</div>
        </div>
        <div class="ana-actions">
          <button class="btn primary" data-ana-no="${no}">生成预分析</button>
          <span class="ana-sub">基于该报文的流状态、DPI 字段与相关报文给出结论</span>
        </div>`;
    }
    drawer.classList.add('open');
  }

  // ----------------------------------------------------------- 预分析

  function openDrawer(title, html) {
    $('drawerTitle').textContent = title;
    $('drawerBody').innerHTML = html;
    $('drawer').classList.add('open');
  }

  async function showAnalysis(params) {
    const q = new URLSearchParams();
    if (params.no) q.set('no', params.no);
    if (params.flow) q.set('flow', params.flow);
    openDrawer('初步预分析', '<div class="muted">正在分析…</div>');
    const a = await api('/api/analysis?' + q.toString());
    if (a.error) { openDrawer('初步预分析', `<div class="notice warn">${esc(a.error)}</div>`); return; }
    openDrawer(a.title || '初步预分析', renderAnalysis(a));
    state.lastAnalysis = a;
  }

  function renderAnalysis(a) {
    const sev = a.severity || 'low';
    const sevLabel = sev === 'high' ? '高危' : sev === 'medium' ? '中危' : '低危';
    const ev = (a.evidence || []).map((x) => `<li>${esc(x)}</li>`).join('') || '<li class="muted">无</li>';
    const iocs = (a.iocs || []).map((x) => `<span class="chip sm">${esc(x)}</span>`).join('') || '<span class="muted">无</span>';
    const steps = (a.nextSteps || []).map((x) => `<li>${esc(x)}</li>`).join('') || '<li class="muted">无</li>';
    const mitre = (a.mitre || []).map((m) => {
      const id = m[0], name = m[1], tactic = m[2];
      return `<li class="mitre"><a href="https://attack.mitre.org/techniques/${encodeURIComponent(id.split('.')[0])}/"
        target="_blank" rel="noopener">${esc(id)}</a> ${esc(name)}
        <span class="muted">· ${esc(tactic)}</span></li>`;
    }).join('') || '<li class="muted">无</li>';

    const maxCount = Math.max(1, ...(a.timeline || []).map((t) => t.count || 1));
    const bars = (a.timeline || []).map((t) =>
      `<div class="tlbar" style="height:${Math.round((t.count / maxCount) * 46) + 3}px"
        title="${esc(t.t)} · ${t.count} 条 · ${esc((t.kinds || []).join('/'))}"></div>`).join('');
    const axis = (a.timeline || []).map((t) => `<span>${esc((t.t || '').slice(3))}</span>`).join('');

    const rows = (a.related || []).map((r) => `<tr class="${r.key ? 'key' : ''}" data-rel-no="${r.no}">
        <td>${r.no}</td><td>${esc(r.time || '')}</td><td>${esc(r.proto || '')}</td>
        <td>${esc(r.app || '')}</td><td>${esc(r.src || '')}</td><td>${esc(r.dst || '')}</td>
        <td>${r.len}</td><td>${esc(r.info || '')}</td></tr>`).join('');

    return `
      <div class="ana-head">
        <span class="chip ${esc(sev)}">${sevLabel}</span>
        <b>${esc(a.title || a.rule || '分析')}</b>
        <span class="ana-sub mono">${esc(a.rule || '')}</span>
        ${a.category ? `<span class="ana-sub">· ${esc(a.category)}</span>` : ''}
        <span class="conf" title="${esc(a.confidenceWhy || '')}">置信度 ${a.confidence}%</span>
      </div>
      <div class="ana-verdict">${esc(a.verdict || '')}</div>
      <div class="ana-sub">置信度依据：${esc(a.confidenceWhy || '—')}</div>

      <div class="ana-sec"><h4>判定依据（逐条可复核）</h4><ul class="ana-list">${ev}</ul></div>
      <div class="ana-sec"><h4>资产与指标</h4><div class="chips">${iocs}</div></div>

      ${bars ? `<div class="ana-sec"><h4>相关报文时间线</h4>
        <div class="tlwrap">${bars}</div><div class="tlaxis">${axis}</div></div>` : ''}

      ${rows ? `<div class="ana-sec"><h4>相关报文（点击行查看报文详情）</h4>
        <div class="relwrap"><table class="rel"><thead><tr><th>#</th><th>时间</th><th>协议</th><th>应用</th>
        <th>源</th><th>目的</th><th>长度</th><th>摘要</th></tr></thead><tbody>${rows}</tbody></table></div>` : ''}

      <div class="ana-sec"><h4>可能手法（MITRE ATT&amp;CK）</h4><ul class="ana-list">${mitre}</ul></div>
      <div class="ana-sec"><h4>建议核查</h4><ol class="ana-list">${steps}</ol></div>
      ${a.falsePositive ? `<div class="ana-sec"><h4>误报可能</h4><div class="ana-sub">${esc(a.falsePositive)}</div></div>` : ''}
      ${a.risk ? `<div class="ana-sec"><h4>影响面</h4><div class="ana-sub">${esc(a.risk)}</div></div>` : ''}

      <div class="ana-actions">
        <button class="btn" id="btnCopyAna">复制分析（Markdown）</button>
        ${a.subject && a.subject.packetNo ? `<button class="btn" data-view-packet="${a.subject.packetNo}">查看触发报文</button>` : ''}
      </div>`;
  }

  async function copyAnalysis() {
    const a = state.lastAnalysis;
    if (!a) return;
    try {
      await navigator.clipboard.writeText(a.markdown || a.verdict || '');
      notice('分析结论已复制到剪贴板');
      setTimeout(() => notice(''), 1500);
    } catch (e) {
      notice('复制失败：' + e.message, true);
    }
  }

  // ----------------------------------------------------------- 攻击侧面板

  async function renderOffense() {
    const tbody = $('offenseRows');
    if (!tbody) return;
    const r = await api('/api/offense');
    const mods = r.modules || [];
    if (!mods.length) { tbody.innerHTML = '<tr><td colspan="4" class="empty">无模块</td></tr>'; return; }
    tbody.innerHTML = mods.map((m) => {
      const st = m.status || 'disabled';
      const cls = st === 'running' ? 'high' : st === 'ready' ? 'medium' : 'low';
      const label = { running: '运行中', ready: '就绪', unavailable: '缺工具', disabled: '未启用', stopped: '已停止' }[st] || st;
      const btn = st === 'running'
        ? `<button class="btn danger" data-off-stop="${esc(m.id)}">停止</button>`
        : `<button class="btn" data-off-start="${esc(m.id)}" ${st === 'ready' ? '' : 'disabled'}>启动</button>`;
      return `<tr>
        <td><b>${esc(m.name || m.id)}</b><div class="ana-sub mono">${esc(m.id)} · 风险 ${esc(m.risk || '-')}</div></td>
        <td><span class="chip ${cls}">${label}</span></td>
        <td>${esc(m.requires || '')}<div class="ana-sub">${esc(m.tool || m.reason || '')}</div></td>
        <td>${btn}</td></tr>`;
    }).join('');
    const running = mods.find((m) => (m.output || []).length);
    if (running && $('offenseOut')) {
      $('offenseOut').textContent = (running.output || []).slice(-12).join('\n') || '（暂无输出）';
    }
  }

  async function offenseAction(id, action) {
    const body = { module: id };
    if (action === 'start') {
      const iface = ($('iface') && $('iface').value) || '13';
      Object.assign(body, { iface, file: state.uploadPath || 'samples/demo.pcap' });
    }
    const r = await api('/api/offense/' + action, { method: 'POST', body: JSON.stringify(body) });
    notice(r.message || (r.ok ? '已执行' : '执行失败'), !r.ok);
    setTimeout(() => renderOffense(), 600);
  }

  function hexdump(hex, ascii) {
    if (!hex) return '(无载荷)';
    const bytes = hex.match(/../g) || [];
    let out = '';
    for (let i = 0; i < bytes.length; i += 16) {
      const chunk = bytes.slice(i, i + 16);
      const hexPart = chunk.join(' ').padEnd(47, ' ');
      const asc = esc((ascii || '').substr(i, 16)).replace(/[^\x20-\x7e]/g, '.');
      out += `<span class="off">${i.toString(16).padStart(4, '0')}</span>  ${hexPart}  <span class="asc">${asc}</span>\n`;
    }
    return out;
  }

  // ----------------------------------------------------------- 会话

  function renderFlows() {
    const q = state.flowSearch;
    const list = state.flows.filter((f) => {
      if (!q) return true;
      return [f.a, f.b, f.ap, f.bp, f.app, f.host, f.proto].join(' ').toLowerCase().includes(q);
    });
    if (!list.length) {
      $('flowRows').innerHTML = '<tr><td colspan="8" class="empty">暂无会话</td></tr>';
      $('flowCount').textContent = '0 条会话';
      return;
    }
    $('flowRows').innerHTML = list.map((f) => {
      const left = `${esc(f.a)}:${f.ap}`;
      const right = `${esc(f.b)}:${f.bp}`;
      return `<tr>
        <td>${protoChip(f.proto)}</td>
        <td>${appChip(f.app)}</td>
        <td>${left} <span class="muted">⇄</span> ${right}</td>
        <td>${esc(f.host || '—')}</td>
        <td>${f.pkts}</td>
        <td>${humanBytes(f.bytes)}</td>
        <td class="muted">${esc(f.state)}</td>
        <td class="muted">${shortTime(f.last)}</td>
      </tr>`;
    }).join('');
    $('flowCount').textContent = `${list.length} 条会话`;
  }

  // ----------------------------------------------------------- DPI 面板

  function tableRows(list, cols, emptyText) {
    if (!list || !list.length) return `<tr><td colspan="${cols}" class="empty">${emptyText || '暂无'}</td></tr>`;
    return list.map((x) => {
      if (cols === 2) return `<tr><td>${esc(x.name)}</td><td>${x.count}</td></tr>`;
      return `<tr><td>${esc(x.name)}</td><td>${x.count}</td><td>${esc(x.size)}</td></tr>`;
    }).join('');
  }

  function renderDpi() {
    const st = state.stats || {};
    $('httpHosts').innerHTML = tableRows(st.httpHosts, 3, '暂无 HTTP 流量');
    $('sniRows').innerHTML = tableRows(st.tlsSni, 3, '暂无 TLS 握手');
    $('dnsRows').innerHTML = tableRows(st.dnsNames, 2, '暂无 DNS 查询');
    $('ja3Rows').innerHTML = tableRows(st.ja3, 2, '暂无指纹');
    $('httpTag').textContent = String((st.httpHosts || []).length);
    $('sniTag').textContent = String((st.tlsSni || []).length);
    $('dnsTag').textContent = String((st.dnsNames || []).length);

    const creds = st.credentials || [];
    $('credTag').textContent = String(creds.length);
    $('credRows').innerHTML = creds.length
      ? creds.map((c) => `<tr><td><span class="chip high">明文</span> ${esc(c.secret)}</td><td class="muted">${esc(c.flow)}</td></tr>`).join('')
      : '<tr><td colspan="2" class="empty">暂无（出现 HTTP Basic / FTP PASS / URL 口令时会显示）</td></tr>';

    $('ja4Rows').innerHTML = tableRows(st.ja4, 2, '暂无 TLS 握手');
    $('labelRows').innerHTML = tableRows(st.labels, 3, '暂无异常特征');
    $('labelTag').textContent = String((st.labels || []).length);

    $('ja4ClientRows').innerHTML = tableRows(st.ja4Client, 2, '暂无 TLS 握手');
    const bl = st.baseline || {};
    const blRows = [
      ['目的地址:端口', bl.destinations || 0],
      ['域名后缀', bl.sniSuffixes || 0],
      ['TLS 指纹', bl.ja4 || 0],
    ].map(([k, v]) => `<tr><td>${esc(k)}</td><td>${v}</td></tr>`).join('');
    $('baselineRows').innerHTML = blRows;
    $('baselineTag').textContent = bl.warmedUp ? '已建立基线' : '学习期';
  }

  // ----------------------------------------------------------- 模糊查询

  async function runQuery() {
    const expr = $('queryInput').value.trim();
    if (!expr) { $('queryCount').textContent = '请输入表达式'; return; }
    state.queryExpr = expr;
    $('queryCount').textContent = '查询中…';
    const r = await api('/api/query?q=' + encodeURIComponent(expr) + '&limit=300');
    if (r.error) {
      state.queryHits = [];
      state.queryInfo = r.error;
      $('queryCount').textContent = '表达式错误';
    } else {
      state.queryHits = r.hits || [];
      state.queryInfo = (r.tokens || []).join(' AND ') || '';
      $('queryCount').textContent = `${r.total} 条命中` + (state.queryInfo ? ' · ' + state.queryInfo : '');
    }
    renderQuery();
  }

  function renderQuery() {
    if (!state.queryExpr) return;
    const rows = state.queryHits;
    if (!rows.length) {
      $('queryRows').innerHTML = `<tr><td colspan="9" class="empty">${esc(state.queryInfo || '没有命中')}</td></tr>`;
      return;
    }
    $('queryRows').innerHTML = rows.map((p) => `<tr class="clickable" data-no="${p.no}">
      <td><span class="chip ${p.score >= 0.95 ? 'app' : 'low'}">${(p.score || 0).toFixed(2)}</span></td>
      <td class="muted">${p.no}</td>
      <td class="muted">${shortTime(p.ts)}</td>
      <td>${addr(p.src, p.sport)}</td>
      <td>${addr(p.dst, p.dport)}</td>
      <td>${protoChip(p.proto)}</td>
      <td>${appChip(p.app)}</td>
      <td class="wrap">${esc(p.info || '')}</td>
      <td class="muted wrap">${esc(p.why || '')}</td>
    </tr>`).join('');
  }

  // ----------------------------------------------------------- 告警

  function renderAlertList() {
    const list = state.alerts.filter((a) => state.alertSev === 'all' || a.severity === state.alertSev);
    $('alertList').innerHTML = list.length ? list.map(alertCard).join('') : '<div class="empty">暂无告警</div>';
    $('alertCount').textContent = `${list.length} 条告警`;
  }

  function notice(text, warn) {
    const box = $('dashNotice');
    if (!box) return;
    if (!text) { renderNotice(); return; }
    box.innerHTML = `<div class="notice ${warn ? 'warn' : ''}">${esc(text)}</div>`;
  }

  boot();
})();
