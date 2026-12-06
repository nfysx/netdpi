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
    offensePollAt: 0,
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
    m = h.match(/^#m=([a-z0-9\-]+)$/);
    if (m) { focusOffenseModule(m[1]); return; }
  }

  /** 打开第 n 条（从新到旧）告警的预分析，供深链与演示使用。 */
  async function openAlertAnalysis(n) {
    const list = await api('/api/alerts?limit=200');
    const arr = Array.isArray(list) ? list : (list.alerts || []);
    switchView('alerts');
    const a = arr[Math.max(0, Math.min(arr.length - 1, n - 1))];
    if (!a) { notice('还没有告警可分析', true); return; }
    showAnalysis({ no: a.packetNo || 0, flow: a.flowKey || '', rule: a.rule || '', ts: a.ts || 0 });
  }

  // ----------------------------------------------------------- 终端
  let termWs = null;
  const termHistory = [];
  let termHistIdx = -1;

  /** 直接往终端面板追加一行（不依赖 WebSocket；攻击侧输出走这里）。 */
  function termAppend(text) {
    termPrint(text);
  }

  function termPrint(text) {
    const box = $('termOut');
    if (!box) return;
    let next = box.textContent + (box.textContent.endsWith('\n') || box.textContent === '' ? '' : '\n') + text;
    if (next.length > 400000) next = '…（更早的输出已截断）\n' + next.slice(-300000);
    box.textContent = next;
    box.scrollTop = box.scrollHeight;
  }

  function openTerminal() {
    if (termWs && termWs.readyState <= 1) return;
    const url = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws/term';
    try { termWs = new WebSocket(url); } catch (e) { notice('终端连接失败：' + e.message, true); return; }
    termWs.onopen = () => { if ($('termState')) $('termState').textContent = '已连接'; };
    termWs.onclose = () => {
      if ($('termState')) $('termState').textContent = '已断开';
      termWs = null;
    };
    termWs.onerror = () => { if ($('termState')) $('termState').textContent = '连接错误'; };
    termWs.onmessage = (ev) => {
      let m; try { m = JSON.parse(ev.data); } catch (e) { return; }
      if (m.t === 'out') termPrint(m.d);
      else if (m.t === 'need-auth') {
        if ($('termState')) $('termState').textContent = '需要口令';
        const saved = sessionStorage.getItem('termToken') || '';
        if (saved) termWs.send(JSON.stringify({ t: 'auth', d: saved }));
        else termPrint('请在下方输入终端口令（「设置」页可查看），然后点「认证」。');
      } else if (m.t === 'auth') {
        if ($('termState')) $('termState').textContent = m.ok ? '已认证' : '认证失败';
        if (m.ok) {
          termPrint('[认证通过]');
        } else {
          termPrint('[认证失败] ' + (m.d || '') + ' —— 可直接重试，连续 5 次会锁 5 分钟');
          if ($('termToken')) { $('termToken').value = ''; $('termToken').focus(); }
          sessionStorage.removeItem('termToken');
          notice('终端口令错误，请重新输入（连续 5 次锁定 5 分钟）', true);
        }
      }
    };
  }

  function termSend(line) {
    if (!termWs || termWs.readyState !== 1) { notice('终端未连接，点「重连」', true); return; }
    termWs.send(JSON.stringify({ t: 'in', d: line }));
    if (line.trim()) { termHistory.push(line); termHistIdx = termHistory.length; }
    termPrint('> ' + line);
  }

  function bindTerminal() {
    if (!$('btnTermSend')) return;
    $('btnTermSend').addEventListener('click', () => {
      const el = $('termIn');
      if (!el.value.trim()) return;
      termSend(el.value);
      el.value = '';
    });
    $('termIn').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); $('btnTermSend').click(); }
      else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (termHistIdx > 0) { termHistIdx--; $('termIn').value = termHistory[termHistIdx] || ''; }
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (termHistIdx < termHistory.length - 1) { termHistIdx++; $('termIn').value = termHistory[termHistIdx] || ''; }
        else { termHistIdx = termHistory.length; $('termIn').value = ''; }
      } else if (e.key === 'c' && e.ctrlKey) {
        e.preventDefault();
        if (termWs && termWs.readyState === 1) termWs.send(JSON.stringify({ t: 'ctrl', d: '\u0003' }));
      }
    });
    $('btnTermCtrlC').addEventListener('click', () => {
      if (termWs && termWs.readyState === 1) termWs.send(JSON.stringify({ t: 'ctrl', d: '\u0003' }));
    });
    const auth = () => {
      const v = ($('termToken') || {}).value || sessionStorage.getItem('termToken') || '';
      if (!v) { notice('请先填终端口令', true); return; }
      sessionStorage.setItem('termToken', v);
      if (termWs && termWs.readyState === 1) termWs.send(JSON.stringify({ t: 'auth', d: v }));
      else openTerminal();
    };
    if ($('btnTermAuth')) $('btnTermAuth').addEventListener('click', auth);
    if ($('btnTermLock')) $('btnTermLock').addEventListener('click', async () => {
      if (termWs && termWs.readyState === 1) termWs.send(JSON.stringify({ t: 'kill' }));
      sessionStorage.removeItem('termToken');
      if ($('termToken')) $('termToken').value = '';
      if ($('termState')) $('termState').textContent = '已锁定';
      termPrint('[已锁定] 重新连接需要再次认证');
    });
    $('btnTermReconnect').addEventListener('click', () => {
      if (termWs) { try { termWs.close(); } catch (e) {} }
      termWs = null;
      openTerminal();
    });
  }

  async function loadSettings() {
    const r = await api('/api/settings');
    if (r.error) return;
    if ($('setEchConfig')) $('setEchConfig').value = r.echConfig || '';
    if ($('setDnsIp')) $('setDnsIp').value = r.dnsSpoofIp || '';
    if ($('setScanPorts')) $('setScanPorts').value = r.scanExtraPorts || '';
    if ($('setTermToken')) $('setTermToken').value = r.terminalToken || '';
    if ($('setTermAllow')) $('setTermAllow').value = r.terminalAllow || '';
    if ($('setTermIdle')) $('setTermIdle').value = r.terminalIdleSec || '600';
  }

  async function saveSettings() {
    const body = {
      echConfig: ($('setEchConfig') || {}).value || '',
      dnsSpoofIp: ($('setDnsIp') || {}).value || '',
      scanExtraPorts: ($('setScanPorts') || {}).value || '',
      terminalAllow: ($('setTermAllow') || {}).value || '127.0.0.1/32,::1/128',
      terminalIdleSec: ($('setTermIdle') || {}).value || '600'
    };
    const r = await api('/api/settings', { method: 'POST', body: JSON.stringify(body) });
    if ($('setState')) $('setState').textContent = r.error ? ('保存失败：' + r.error) : '已保存';
    if (r.error) notice(r.error, true);
  }

  function switchView(name) {
    state.view = name;
    document.querySelectorAll('#nav button').forEach((x) => x.classList.toggle('active', x.dataset.view === name));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + name));
    if (name === 'offense' || name === 'help') { renderOffense(); renderScanProfiles(); }
    if (name === 'term') openTerminal();
    if (name === 'settings') loadSettings();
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
      const ana = e.target.closest('[data-ana-no],[data-ana-flow],[data-ana-rule]');
      if (ana) {
        showAnalysis({
          no: Number(ana.dataset.anaNo || 0),
          flow: ana.dataset.anaFlow || '',
          rule: ana.dataset.anaRule || '',
          ts: Number(ana.dataset.anaTs || 0)
        });
        return;
      }
      const offStart = e.target.closest('[data-off-start]');
      if (offStart) { offenseAction(offStart.dataset.offStart, 'start').then(() => { }); return; }
      const offStop = e.target.closest('[data-off-stop]');
      if (offStop) { offenseAction(offStop.dataset.offStop, 'stop'); return; }
      const tgt = e.target.closest('[data-target-act]');
      if (tgt) { targetedAttack(Number(tgt.dataset.targetNo || 0), tgt.dataset.targetAct); return; }
      const offPlan = e.target.closest('[data-off-plan]');
      if (offPlan) { offensePlan(offPlan.dataset.offPlan); return; }
      if (e.target.closest('#btnOffRefresh')) { renderOffense(); }
    });

    $('pktRows').addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-no]');
      if (tr) showDetail(Number(tr.dataset.no));
    });
    $('queryRows').addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-no]');
      if (tr) showDetail(Number(tr.dataset.no));
    });
    bindTerminal();
    if ($('btnSaveSettings')) $('btnSaveSettings').addEventListener('click', saveSettings);
    if ($('btnRotateToken')) $('btnRotateToken').addEventListener('click', async () => {
      const r = await api('/api/settings/terminal-token', { method: 'POST', body: '{}' });
      if (r.error) { notice(r.error, true); return; }
      if ($('setTermToken')) $('setTermToken').value = r.terminalToken;
      sessionStorage.removeItem('termToken');
      notice('已生成新口令：旧口令立即失效，请到「终端」页重新认证');
    });
    if ($('btnCopyToken')) $('btnCopyToken').addEventListener('click', async () => {
      const v = ($('setTermToken') || {}).value || '';
      try { await navigator.clipboard.writeText(v); notice('口令已复制'); }
      catch (e) { notice('复制失败，请手动选择复制', true); }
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
    if (state.view === 'dashboard' || state.view === 'dash') { renderChart(); renderAppBars(); renderTalkers(); renderDashAlerts(); }
    else if (state.view === 'packets') renderPackets();
    else if (state.view === 'flows') renderFlows();
    else if (state.view === 'dpi') renderDpi();
    else if (state.view === 'query') renderQuery();
    else if (state.view === 'alerts') renderAlertList();
    else if (state.view === 'offense') {
      const now = Date.now();
      if (now - state.offensePollAt > 1200) {      // 节流：最多 ~0.8 次/秒
        state.offensePollAt = now;
        refreshOffenseLive();
      }
    }
  }

  /** 数值变化时闪一下：只改 class，不重排。 */
  function bumpKpis() {
    document.querySelectorAll('#kpis .kpi b').forEach((el) => {
      const v = el.textContent;
      if (el.dataset.v !== v) {
        el.dataset.v = v;
        el.classList.remove('bump');
        void el.offsetWidth;          // 重置动画
        el.classList.add('bump');
      }
    });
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
    bumpKpis();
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

  /** 刻度取整：1/2/5×10^n，保证 4 等分后刻度互不重复。 */
  function niceMax(v) {
    if (v <= 5) return 4;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    const n = v / p;
    const m = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
    return m * p;
  }

  function fmtTick(v) {
    if (v >= 1000) return (v / 1000).toFixed(v % 1000 === 0 ? 0 : 1) + 'k';
    return Number.isInteger(v) ? String(v) : v.toFixed(1);
  }

  function renderChart() {
    const canvas = $('chart');
    if (!canvas) return;
    const series = (state.stats && state.stats.series) || [];
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 600;
    const h = Math.max(120, canvas.clientHeight || 150);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const padL = 40, padR = 10, padT = 12, padB = 20;
    const iw = Math.max(10, w - padL - padR);
    const ih = Math.max(10, h - padT - padB);
    const rawMax = Math.max(1, ...series.map((s) => s.p || 0));
    const maxP = niceMax(rawMax);          // 刻度取整到 1/2/5×10^n，读数更稳

    // 网格 + 纵轴刻度（工程图纸感：细线、等宽小字）
    ctx.font = '9px "Cascadia Mono", Consolas, monospace';
    ctx.textBaseline = 'middle';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = padT + (ih * i) / 4;
      ctx.strokeStyle = i === 4 ? '#3a3a3a' : '#232323';
      ctx.beginPath();
      ctx.moveTo(padL, y + 0.5);
      ctx.lineTo(w - padR, y + 0.5);
      ctx.stroke();
      const val = (maxP * (4 - i)) / 4;
      ctx.fillStyle = '#7d7a72';
      ctx.textAlign = 'right';
      ctx.fillText(fmtTick(val), padL - 6, y);
    }
    // 横轴刻度：0/30/60 秒
    ctx.textAlign = 'center';
    ctx.fillStyle = '#7d7a72';
    [0, 0.5, 1].forEach((f) => {
      const x = padL + iw * f;
      ctx.strokeStyle = '#232323';
      ctx.beginPath();
      ctx.moveTo(x + 0.5, padT);
      ctx.lineTo(x + 0.5, padT + ih);
      ctx.stroke();
      ctx.fillText(f === 0 ? '60s' : f === 0.5 ? '30s' : '0', x, padT + ih + 10);
    });

    const hasData = series.some((x) => (x.p || 0) > 0 || (x.b || 0) > 0);
    if (series.length < 2 || !hasData) {
      // 空态：给一条中线提示，而不是一块纯黑
      ctx.fillStyle = '#6f6c64';
      ctx.textAlign = 'center';
      ctx.font = '10px "Cascadia Mono", Consolas, monospace';
      ctx.fillText('等待流量 · 开始抓包或回放 pcap 后出现曲线', padL + iw / 2, padT + ih / 2);
      $('rateTag').textContent = '0 pps';
      return;
    }

    // 字节面积（信号黄淡填充）
    const maxB = Math.max(1, ...series.map((s) => s.b || 0));
    ctx.beginPath();
    series.forEach((s, i) => {
      const x = padL + (iw * i) / (series.length - 1);
      const y = padT + ih - (ih * (s.b || 0)) / maxB;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.lineTo(padL + iw, padT + ih);
    ctx.lineTo(padL, padT + ih);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, padT, 0, padT + ih);
    grad.addColorStop(0, 'rgba(255,250,0,.18)');
    grad.addColorStop(1, 'rgba(255,250,0,.01)');
    ctx.fillStyle = grad;
    ctx.fill();

    // 包速率折线（信号黄实线）
    ctx.beginPath();
    series.forEach((s, i) => {
      const x = padL + (iw * i) / (series.length - 1);
      const y = padT + ih - (ih * (s.p || 0)) / maxP;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = '#fffa00';
    ctx.lineWidth = 1.6;
    ctx.stroke();

    // 末点标记
    const last = series[series.length - 1];
    const lx = padL + iw;
    const ly = padT + ih - (ih * (last.p || 0)) / maxP;
    ctx.fillStyle = '#fffa00';
    ctx.beginPath();
    ctx.arc(lx, ly, 2.5, 0, Math.PI * 2);
    ctx.fill();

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
    const focus = a.packetNo
      ? `data-ana-no="${a.packetNo}"`
      : `data-ana-rule="${esc(a.rule || '')}" data-ana-ts="${a.ts || 0}"`;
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
      const add = (k, v) => {
        if (v === '' || v === null || v === undefined || v === -1) return;
        kv.push(`<div class="k">${esc(k)}</div><div class="v">${esc(String(v))}</div>`);
      };
      const sec = (t) => kv.push(`<div class="kv-sec">${esc(t)}</div>`);

      sec('基本');
      add('时间', timeOf(d.ts));
      add('长度', d.len + ' 字节（捕获 ' + d.capLen + '）');
      sec('链路层');
      add('链路层', d.link);
      add('源 MAC', d.ethSrc);
      add('目的 MAC', d.ethDst);
      add('VLAN', d.vlan);
      sec('网络层');
      add('IP 版本', d.ipVersion);
      add('源地址', d.src + (d.sport ? ':' + d.sport : ''));
      add('目的地址', d.dst + (d.dport ? ':' + d.dport : ''));
      sec('传输层');
      add('传输层', d.proto);
      add('TTL / Hop', d.ttl);
      add('TCP 标志', d.flags);
      add('Seq / Ack', d.proto === 'TCP' ? d.seq + ' / ' + d.ack : '');
      add('窗口', d.window);
      add('TCP 头长', d.tcpHeaderLen);
      add('UDP 长度', d.udpLen);
      add('ICMP 类型', d.icmpType);
      add('载荷长度', d.payloadLen + (d.payloadTruncated ? '（截断）' : ''));
      sec('应用层');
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
        </div>
        <div class="ana-sec">
          <h4>攻击侧动作（对这条流）</h4>
          <div class="ana-actions" style="margin-top:0;flex-wrap:wrap">
            <button class="btn" data-target-act="scan" data-target-no="${no}">端口扫描 ${esc(String(d.dst || ''))}:${esc(String(d.dport || ''))} + 常见端口</button>
            <button class="btn" data-target-act="http" data-target-no="${no}"
              ${String(d.app || '').toUpperCase().includes('HTTP') ? '' : 'disabled'}>HTTP 重放</button>
            <button class="btn" data-target-act="http-session" data-target-no="${no}"
              ${String(d.app || '').toUpperCase().includes('HTTP') ? '' : 'disabled'}>会话重放（Cookie）</button>
            <button class="btn" data-target-act="dns" data-target-no="${no}">DNS 投毒</button>
            <button class="btn" data-target-act="ech" data-target-no="${no}">ECH 探测</button>
            <button class="btn danger" data-target-act="arp" data-target-no="${no}">ARP 中间人</button>
          </div>
          <div class="ana-sub" style="margin-top:6px">
            调用攻击侧对应模块，结果在「攻击侧」页可见；缺外部工具的模块会直接提示。
          </div>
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
    if (params.rule) q.set('rule', params.rule);
    if (params.ts) q.set('ts', params.ts);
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

  /** #m=<id>：切到攻击侧并高亮/滚动到指定模块。 */
  async function focusOffenseModule(id) {
    switchView('offense');
    await renderOffense();
    const card = document.querySelector('.off-card[data-mod="' + CSS.escape(id) + '"]');
    if (!card) { notice('没有找到模块：' + id, true); return; }
    document.querySelectorAll('.off-card.focus').forEach((c) => c.classList.remove('focus'));
    card.classList.add('focus');
    card.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }

  /** 停留在攻击侧时只更新状态/指标/控制台，不重建整块 DOM。 */
  async function refreshOffenseLive() {
    const grid = $('offenseGrid');
    if (!grid) return;
    const r = await api('/api/offense');
    const mods = r.modules || [];
    if (!mods.length) return;
    mods.forEach((m) => {
      const card = grid.querySelector('.off-card[data-mod="' + CSS.escape(m.id) + '"]');
      if (!card) return;
      const st = m.status || 'disabled';
      const pair = OFF_STATUS[st] || ['low', st];
      const chip = card.querySelector('.chip');
      if (chip) { chip.textContent = pair[1]; chip.className = 'chip ' + pair[0]; }
      card.classList.toggle('running', st === 'running');
      const metric = [
        m.lines != null ? 'lines ' + m.lines : '',
        m.dropped ? 'dropped ' + m.dropped : '',
        m.elapsedMs ? 'elapsed ' + (m.elapsedMs / 1000).toFixed(1) + 's' : '',
        m.progress ? 'progress ' + m.progress : '',
      ].filter(Boolean).join(' \u00b7 ');
      const bar = card.querySelector('.bar i');
      if (bar && m.progress && String(m.progress).includes('/')) {
        const parts = String(m.progress).split('/');
        bar.style.width = Math.min(100, Math.round((Number(parts[0]) / Math.max(1, Number(parts[1]))) * 100)) + '%';
      }
      const mx = card.querySelector('.metric');
      if (mx) mx.textContent = metric || '-';
    });
    const withOut = mods.filter((m) => (m.output || []).length);
    const pick = withOut.find((m) => m.status === 'running') || withOut[withOut.length - 1];
    if ($('offenseOut')) {
      $('offenseOut').textContent = pick
        ? '# ' + pick.id + ' \u00b7 ' + pick.status + '\n' + (pick.output || []).slice(-60).join('\n')
        : '\uff08\u542f\u52a8\u6a21\u5757\u540e\u8fd9\u91cc\u663e\u793a\u8f93\u51fa\uff09';
    }
  }

  const OFF_STATUS = {
    running: ['running', '运行中'],
    ready: ['ready', '就绪'],
    unavailable: ['unavail', '缺工具'],
    disabled: ['disabled', '未启用'],
    stopped: ['stopped', '已停止'],
  };

  async function renderScanProfiles() {
    if (!$('scanProfileRows')) return;
    const rows = await api('/api/scan-profiles?limit=20');
    if (!Array.isArray(rows)) return;
    const chip = (v) => {
      const cls = v === 'proxy-intercepted' ? 'high' : (v === 'all-filtered' ? 'medium' : 'low');
      return `<span class="chip ${cls}">${esc(v)}</span>`;
    };
    $('scanProfileRows').innerHTML = rows.length
      ? rows.map((r) => `<tr>
          <td class="mono">${esc(r.ts)}</td>
          <td class="mono">${esc(r.target)}</td>
          <td class="mono">${esc(r.ports)}</td>
          <td>${r.total}</td>
          <td>${r.open}</td>
          <td>${r.uncertain}</td>
          <td>${r.closed}</td>
          <td>${r.timeout}</td>
          <td>${chip(r.verdict)}</td>
          <td class="mono">${r.elapsedMs} ms</td>
        </tr>`).join('')
      : '<tr><td colspan="10" class="empty">还没有扫描记录</td></tr>';
    if ($('scanProfileCount')) $('scanProfileCount').textContent = rows.length ? rows.length + ' 条' : '';
  }

  async function renderOffense() {
    const grid = $('offenseGrid');
    if (!grid) return;
    const r = await api('/api/offense');
    const mods = r.modules || [];
    if (!mods.length) {
      grid.innerHTML = '<div class="empty">无模块（未启用攻击侧？启动时加 --offense）</div>';
      return;
    }
    grid.innerHTML = mods.map((m, i) => {
      const st = m.status || 'disabled';
      const [cls, label] = OFF_STATUS[st] || ['low', st];
      const pct = m.progress && String(m.progress).includes('/')
        ? Math.min(100, Math.round((Number(String(m.progress).split('/')[0]) /
            Math.max(1, Number(String(m.progress).split('/')[1]))) * 100))
        : (st === 'running' ? 35 : 0);
      const act = st === 'running'
        ? `<button class="btn danger" data-off-stop="${esc(m.id)}">停止</button>
           <button class="btn" data-off-plan="${esc(m.id)}">规划</button>`
        : `<button class="btn primary" data-off-start="${esc(m.id)}" ${st === 'ready' ? '' : 'disabled'}>启动</button>
           <button class="btn" data-off-plan="${esc(m.id)}">规划</button>`;
      const metric = [
        m.lines != null ? `lines ${m.lines}` : '',
        m.dropped ? `dropped ${m.dropped}` : '',
        m.elapsedMs ? `elapsed ${(m.elapsedMs / 1000).toFixed(1)}s` : '',
        m.progress ? `progress ${m.progress}` : '',
      ].filter(Boolean).join(' · ');
      return `<div class="off-card ${st === 'running' ? 'running' : ''}" data-mod="${esc(m.id)}">
        <div class="top">
          <span class="code">${String(i + 1).padStart(2, '0')}</span>
          <span class="nm">${esc(m.name || m.id)}</span>
          <span class="chip ${cls}" style="margin-left:auto">${label}</span>
        </div>
        <div class="meta">${esc(m.id)} · 风险 ${esc(m.risk || '-')}</div>
        <div class="meta">${esc(m.requires || '')}</div>
        <div class="meta">${esc(m.tool || m.reason || '')}</div>
        <div class="meta metric">${esc(metric || '-')}</div>
        <div class="bar"><i style="width:${pct}%"></i></div>
        <div class="acts">${act}</div>
      </div>`;
    }).join('');

    // 控制台：优先显示正在运行（或最近有输出）的模块尾部
    const withOut = mods.filter((m) => (m.output || []).length);
    const pick = withOut.find((m) => m.status === 'running') || withOut[withOut.length - 1];
    if ($('offenseOut')) {
      $('offenseOut').textContent = pick
        ? `# ${pick.id} · ${pick.status}\n` + (pick.output || []).slice(-60).join('\n')
        : '（启动模块后这里显示输出）';
    }
  }

  /** 检测侧选中报文 → 调攻击侧模块（scan / http / arp）。 */
  /** 把攻击侧模块输出实时镜像到 08 终端（不依赖 WS，直接写 #termOut）。 */
  async function mirrorModule(id, label) {
    const box = $('termOut');
    if (!box) return;
    const stamp = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    termAppend(`\n──── [${stamp}] 攻击侧模块 ${label || id} 输出 ────`);
    let seen = 0;
    const t0 = Date.now();
    for (;;) {
      let m = null;
      try {
        const j = await api('/api/offense');
        m = (j.modules || []).find((x) => x.id === id);
      } catch (e) { /* 网络抖动继续等 */ }
      if (m) {
        const out = m.output || [];
        if (out.length > seen) {
          out.slice(seen).forEach((l) => termAppend('  ' + l));
          seen = out.length;
        }
        if (!['running', 'starting'].includes(m.status)) break;
      }
      if (Date.now() - t0 > 180000) { termAppend('  （等待超时，输出可能仍在继续）'); break; }
      await new Promise((r) => setTimeout(r, 700));
    }
    termAppend(`──── 输出结束（${seen} 行）· 完整记录随时可在「攻击侧」页或本页回看 ────`);
    notice(`模块 ${label || id} 输出已结束，见「08 终端」（也可在「攻击侧」页查看）`);
  }

  async function targetedAttack(no, action) {
    if (!no) { notice('这条记录没有报文号，无法定位', true); return; }
    const r = await api('/api/targeted', { method: 'POST', body: JSON.stringify({ no, action }) });
    if (r.error) { notice(r.error, true); return; }
    notice((r.message || '已启动') + ' · 输出显示在「08 终端」', !r.ok);
    switchView('offense');
    renderOffense();
    mirrorModule(r.module, r.module);
  }

  async function offensePlan(id) {
    const r = await api('/api/offense/plan', { method: 'POST', body: JSON.stringify({ module: id }) });
    const lines = (r.plan || r.steps || r.lines || []);
    const body = Array.isArray(lines) && lines.length
      ? `<pre class="console">${esc(lines.join('\n'))}</pre>`
      : `<div class="ana-sub">${esc(r.message || r.error || '没有返回规划内容')}</div>`;
    openDrawer('执行规划 · ' + id, body);
  }

  async function offenseAction(id, action) {
    const body = { module: id };
    if (action === 'start') {
      const iface = ($('iface') && $('iface').value) || '13';
      Object.assign(body, { iface, file: state.uploadPath || 'samples/demo.pcap' });
    }
    const r = await api('/api/offense/' + action, { method: 'POST', body: JSON.stringify(body) });
    notice(r.message || (r.ok ? '已执行' : '执行失败'), !r.ok);
    renderOffense();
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
    if ($('unifiedRows')) $('unifiedRows').innerHTML = tableRows(st.unified, 3, '暂无 TCP 流量');
    if ($('deviceRows')) {
      const devs = st.devices || [];
      $('deviceRows').innerHTML = devs.length
        ? devs.map((d) => {
            const skew = d.skewPpm ? (d.skewPpm > 0 ? '+' : '') + d.skewPpm + ' ppm' : '-';
            return `<tr>
            <td class="mono">${esc(d.id)}</td>
            <td class="mono">${esc((d.ips || []).join(', ') || '-')}</td>
            <td class="mono">${esc(skew)}</td>
            <td class="mono">${esc(d.ipIdMode || '-')}</td>
            <td class="mono">${esc((d.ja4 || []).join(', ') || '-')}</td>
            <td>${(d.packets || 0).toLocaleString()}</td>
          </tr>`;
          }).join('')
        : '<tr><td colspan="6" class="empty">暂无设备</td></tr>';
    }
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
    if (!text) { renderNotice(); return; }
    // 浮层提示：任何页面都能看到（原来只写仪表盘的 #dashNotice，切页就看不见）
    let host = $('toastHost');
    if (!host) {
      host = document.createElement('div');
      host.id = 'toastHost';
      document.body.appendChild(host);
    }
    const el = document.createElement('div');
    el.className = 'toast' + (warn ? ' warn' : '');
    el.textContent = text;
    host.appendChild(el);
    setTimeout(() => el.remove(), 6000);
    const box = $('dashNotice');
    if (box && state.view === 'dashboard') box.innerHTML = `<div class="notice ${warn ? 'warn' : ''}">${esc(text)}</div>`;
  }

  boot();
})();
