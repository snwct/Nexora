(() => {
  const PATH_COLORS = ['#1f6feb', '#2da44e', '#d97706', '#8250df', '#0e7490', '#cf222e', '#6e7781', '#0550ae'];
  const TOKEN_KEY = 'nexora_api_token';

  const $ = (id) => document.getElementById(id);

  function getToken() {
    try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch (_) { return ''; }
  }

  function setToken(tok) {
    try {
      if (tok) sessionStorage.setItem(TOKEN_KEY, tok);
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch (_) {}
  }

  function authHeaders(extra) {
    const h = Object.assign({}, extra || {});
    const tok = getToken();
    if (tok) h['Authorization'] = 'Bearer ' + tok;
    return h;
  }

  function num(v) {
    const n = Number(v);
    return Number.isFinite(n) ? n : 0;
  }

  function fmtBps(bps) {
    const v = num(bps);
    if (v <= 0) return '0.0 Kbps';
    if (v >= 1e9) return (v / 1e9).toFixed(2) + ' Gbps';
    if (v >= 1e6) return (v / 1e6).toFixed(2) + ' Mbps';
    return (v / 1e3).toFixed(1) + ' Kbps';
  }

  function fmtBytes(b) {
    const v = num(b);
    if (v <= 0) return '0 B';
    if (v >= 1073741824) return (v / 1073741824).toFixed(2) + ' GiB';
    if (v >= 1048576) return (v / 1048576).toFixed(2) + ' MiB';
    if (v >= 1024) return (v / 1024).toFixed(1) + ' KiB';
    return Math.round(v) + ' B';
  }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function fmtAddrPort(ip, port) {
    const h = String(ip ?? '');
    const p = port ?? 0;
    return h.includes(':') ? `[${h}]:${p}` : `${h}:${p}`;
  }

  function stateBadge(st) {
    const label = esc(st || 'UNKNOWN');
    if (st === 'ACTIVE') return `<span class="badge b-ok">${label}</span>`;
    if (st === 'WARMUP' || st === 'DEGRADED' || st === 'DRAINING' || st === 'SUSPENDED') {
      return `<span class="badge b-warn">${label}</span>`;
    }
    if (st === 'FAILED' || st === 'CLOSED') return `<span class="badge b-err">${label}</span>`;
    return `<span class="badge b-neutral">${label}</span>`;
  }

  async function apiGet(path) {
    const res = await fetch(path, { cache: 'no-store', headers: authHeaders() });
    if (res.status === 401) {
      const err = new Error('未授权 (HTTP 401)，请点击右上角“访问令牌”配置 Bearer Token');
      err.status = 401;
      throw err;
    }
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return res.json();
  }

  async function apiPost(path, body) {
    const res = await fetch(path, {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });
    const txt = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(txt); } catch (_) { parsed = { raw: txt }; }
    if (res.status === 401) {
      throw new Error('未授权 (HTTP 401)，请先配置访问令牌');
    }
    if (!res.ok) throw new Error((parsed && parsed.error) || ('HTTP ' + res.status));
    return parsed;
  }

  // Tab navigation
  document.querySelectorAll('#nav-tabs .tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#nav-tabs .tab').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      $('tab-' + btn.dataset.tab).classList.add('active');
      if (btn.dataset.tab === 'config' && !$('config-editor').value) loadConfig();
      if (btn.dataset.tab === 'remote' && window.__nexoraRemote) window.__nexoraRemote.onTabActivated();
      if (btn.dataset.tab === 'events') loadNetplan();
    });
  });

  // Delegated click handler for path drain buttons
  $('paths-tbody').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('[data-drain]');
    if (!btn) return;
    const pathID = Number(btn.dataset.drain);
    const sessionTag = btn.dataset.session || '';
    if (!pathID) return;
    try {
      await apiPost('/api/v1/path/drain', { path_id: pathID, session_tag: sessionTag });
      triggerPollNow();
    } catch (e) {
      alert('排空失败: ' + e.message);
    }
  });

  // Delegated click handler for explicit flow close buttons
  $('flows-tbody').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('[data-close-flow]');
    if (!btn) return;
    const flowID = Number(btn.dataset.closeFlow);
    if (!flowID) return;
    try {
      await apiPost('/api/v1/flows/close', { flow_id: flowID });
      triggerPollNow();
    } catch (e) {
      alert('关闭连接失败: ' + e.message);
    }
  });

  // Delegated click handler for cutting over all active flows of a device
  $('devices-tbody').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('[data-close-device]');
    if (!btn) return;
    const deviceID = btn.dataset.closeDevice || '';
    const originEdge = btn.dataset.originEdge || '';
    if (!deviceID) return;
    try {
      await apiPost('/api/v1/flows/close', { origin_edge_id: originEdge, device_id: deviceID });
      triggerPollNow();
    } catch (e) {
      alert('切断设备旧连接失败: ' + e.message);
    }
  });

  // HiDPI Canvas line chart renderer
  function drawLineChart(canvas, seriesList, yUnitFn) {
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const W = rect.width;
    const H = rect.height;
    const pad = { l: 56, r: 12, t: 10, b: 22 };
    const pw = W - pad.l - pad.r;
    const ph = H - pad.t - pad.b;

    ctx.clearRect(0, 0, W, H);

    let maxVal = 0;
    let maxLen = 0;
    for (const s of seriesList) {
      if (s.values.length > maxLen) maxLen = s.values.length;
      for (const v of s.values) {
        if (v > maxVal) maxVal = v;
      }
    }
    if (maxVal <= 0) maxVal = 1;
    maxVal *= 1.12;

    // Horizontal gridlines & labels
    ctx.strokeStyle = '#eceef2';
    ctx.fillStyle = '#5c6776';
    ctx.font = '11px ui-monospace, SFMono-Regular, monospace';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';
    const steps = 4;
    for (let i = 0; i <= steps; i++) {
      const y = pad.t + ph - (ph * i) / steps;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(W - pad.r, y);
      ctx.stroke();
      const val = (maxVal * i) / steps;
      ctx.fillText(yUnitFn(val), pad.l - 6, y);
    }

    if (maxLen < 2) {
      ctx.fillStyle = '#8b949e';
      ctx.textAlign = 'center';
      ctx.fillText('等待采样数据...', pad.l + pw / 2, pad.t + ph / 2);
      return;
    }

    // Draw series
    for (const s of seriesList) {
      if (s.values.length < 2) continue;
      ctx.strokeStyle = s.color;
      ctx.lineWidth = s.dashed ? 1.3 : 1.8;
      ctx.setLineDash(s.dashed ? [4, 3] : []);
      ctx.beginPath();
      const n = s.values.length;
      for (let i = 0; i < n; i++) {
        const x = pad.l + (pw * i) / (maxLen - 1);
        const y = pad.t + ph - (Math.min(num(s.values[i]), maxVal) / maxVal) * ph;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();
    }
    ctx.setLineDash([]);
  }

  function renderThroughputChart(points) {
    drawLineChart($('chart-throughput'), [
      { color: '#1f6feb', values: points.map((p) => num(p.user_delivered_down_bps)) },
      { color: '#2da44e', values: points.map((p) => num(p.user_delivered_up_bps)) },
      { color: '#8b949e', dashed: true, values: points.map((p) => num(p.outer_wire_up_bps) + num(p.outer_wire_down_bps)) },
      { color: '#d97706', values: points.map((p) => num(p.repair_bps)) },
    ], (v) => (v >= 1e6 ? (v / 1e6).toFixed(1) + 'M' : (v / 1e3).toFixed(0) + 'K'));
  }

  function renderRTTChart(points) {
    const pathSet = new Set();
    points.forEach((p) => Object.keys(p.path_rtt_ms || {}).forEach((id) => pathSet.add(id)));
    const ids = Array.from(pathSet).sort((a, b) => Number(a) - Number(b));
    const series = ids.map((id, idx) => ({
      color: PATH_COLORS[idx % PATH_COLORS.length],
      values: points.map((p) => num(p.path_rtt_ms && p.path_rtt_ms[id])),
    }));
    $('rtt-legend').innerHTML = ids.map((id, idx) =>
      `<span class="leg"><i style="background:${PATH_COLORS[idx % PATH_COLORS.length]}"></i>Path ${esc(id)}</span>`
    ).join('');
    drawLineChart($('chart-rtt'), series, (v) => num(v).toFixed(0) + 'ms');
  }

  function renderWeightBars(paths) {
    const el = $('weight-bars');
    if (!paths || paths.length === 0) {
      el.innerHTML = '<div class="muted">暂无活跃路径</div>';
      return;
    }
    el.innerHTML = paths.map((p, idx) => {
      const pct = Math.max(0, Math.min(100, num(p.weight_pct)));
      const color = PATH_COLORS[idx % PATH_COLORS.length];
      return `
        <div class="bar-row">
          <div class="mono">P${esc(p.path_id)} (${esc(p.wan_name || 'wan')}) ${stateBadge(p.state)}</div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct.toFixed(1)}%;background:${color}"></div></div>
          <div class="mono muted">${pct.toFixed(1)}% · ${num(p.srtt_ms).toFixed(1)}ms · ${fmtBytes(p.inflight_bytes)}/${fmtBytes(p.cwnd_bytes)}</div>
        </div>
      `;
    }).join('');
  }

  function renderStatus(st, history) {
    $('meta-role').textContent = st.role || '--';
    $('meta-version').textContent = `${st.version || ''} (${st.commit || ''})`;

    const latest = history.length ? history[history.length - 1] : {};
    $('kpi-goodput').textContent = `${fmtBps(latest.user_delivered_down_bps)} / ${fmtBps(latest.user_delivered_up_bps)}`;
    $('kpi-wire').textContent = `外层口径: ${fmtBps(latest.outer_wire_down_bps)} / ${fmtBps(latest.outer_wire_up_bps)}`;

    const paths = st.paths || [];
    const sessions = st.sessions || [];
    const activePaths = paths.filter((p) => p.state === 'ACTIVE').length;
    const degraded = paths.some((p) => p.carrier_degraded);
    $('kpi-paths').textContent = `${activePaths}/${paths.length} · ${sessions.length}`;
    $('kpi-carrier').textContent = degraded ? '承载: 含 TCP 降级路径' : '承载: 原生 UDP';

    const activeFlows = sessions.reduce((acc, s) => acc + num(s.active_flows), 0);
    $('kpi-flows').textContent = String(activeFlows);
    $('kpi-reorder').textContent = `重排均时延: ${num(st.reorder && st.reorder.avg_wait_ms).toFixed(1)} ms | 缺包跳过: ${num(st.reorder && st.reorder.gaps_skipped)}`;

    $('kpi-repair').textContent = fmtBytes(st.counters && st.counters.repair_bytes);
    $('kpi-drops').textContent = `重组丢弃: ${num(st.counters && st.counters.reassembly_drop)} | 队列丢弃: ${num(st.counters && st.counters.queue_drop)}`;

    $('kpi-mem').textContent = fmtBytes(st.memory_alloc_bytes);
    $('kpi-mem-cap').textContent = `系统占用: ${fmtBytes(st.memory_sys_bytes)} | 阈值: ${fmtBytes(st.memory_warn_bytes)}`;

    const dns = st.dns || {};
    const sni = st.sni || {};
    const dnsProto = dns.protocol ? `(${dns.protocol})` : '';
    const dnsLabel = dns.enabled ? `DNS${dnsProto} ${num(dns.queries_total)}` : 'DNS 关';
    if (st.role === 'gateway') {
      $('kpi-dns-sni').textContent = dnsLabel;
      $('kpi-dns-sub').textContent = `UDP: ${num(dns.udp_queries)} | TCP: ${num(dns.tcp_queries)} | 缓存: ${num(dns.cache_hits)} | 拒绝: ${num(dns.denied_queries)}`;
    } else {
      const sniLabel = sni.enabled ? `SNI(${sni.mode || 'obs'}) ${num(sni.matched_sni)}` : 'SNI 关';
      $('kpi-dns-sni').textContent = `${dnsLabel} · ${sniLabel}`;
      $('kpi-dns-sub').textContent = `UDP/TCP: ${num(dns.udp_queries)}/${num(dns.tcp_queries)} | 直连: ${num(dns.direct_queries)} | 出口: ${num(dns.egress_queries)} | AAAA过滤: ${num(dns.aaaa_filtered)} | QUIC: ${num(sni.quic_observed)}`;
    }

    $('overview-updated').textContent = '刷新于 ' + new Date().toLocaleTimeString();

    renderWeightBars(paths);

    // Paths table
    $('paths-tbody').innerHTML = paths.map((p) => `
      <tr class="mono">
        <td>${esc(p.path_id)} (e${esc(p.path_epoch)})</td>
        <td>${esc(p.wan_name)} (#${esc(p.wan_id)})</td>
        <td>${stateBadge(p.state)}</td>
        <td>${p.carrier_degraded ? '<span class="badge b-warn">tcp_degraded</span>' : '<span class="badge b-neutral">native_udp</span>'}</td>
        <td>${esc(p.remote_addr)}</td>
        <td>${esc(p.effective_outer_mtu)} B</td>
        <td>${num(p.srtt_ms).toFixed(1)} / ${num(p.rtt_var_ms).toFixed(1)} ms</td>
        <td>${(num(p.loss_rate) * 100).toFixed(2)}%</td>
        <td>${fmtBytes(p.inflight_bytes)} / ${fmtBytes(p.cwnd_bytes)}</td>
        <td>${fmtBps(p.pacing_rate_bps)}</td>
        <td>${num(p.weight_pct).toFixed(1)}%</td>
        <td><button class="btn btn-sm" data-drain="${esc(p.path_id)}" data-session="${esc(p.session_tag || '')}">排空</button></td>
      </tr>
    `).join('') || '<tr><td colspan="12" class="muted">暂无路径</td></tr>';

    // Sessions table
    $('sessions-tbody').innerHTML = sessions.map((s) => `
      <tr class="mono">
        <td>${esc(s.session_tag)}</td>
        <td>${esc(s.session_epoch)}</td>
        <td>${stateBadge(s.state)}</td>
        <td>${esc(s.key_epoch)}</td>
        <td>${esc(s.key_ref)}</td>
        <td>${esc(s.active_flows)} / ${esc(s.max_flows)}</td>
        <td>${esc(s.pending_control)}</td>
      </tr>
    `).join('') || '<tr><td colspan="7" class="muted">暂无会话</td></tr>';

    // Budgets
    const b = st.budgets || {};
    const items = [];
    Object.entries(b.wan_up_bps || {}).forEach(([id, up]) => {
      items.push(`<div class="kv-item"><strong>WAN #${esc(id)}</strong><br>上行: ${fmtBps(up)} · 下行: ${fmtBps((b.wan_down_bps || {})[id])}</div>`);
    });
    Object.entries(b.egress_up_bps || {}).forEach(([id, up]) => {
      items.push(`<div class="kv-item"><strong>出口 #${esc(id)}</strong><br>上行: ${fmtBps(up)} · 下行: ${fmtBps((b.egress_down_bps || {})[id])}</div>`);
    });
    $('budget-summary').innerHTML = items.join('') || '<div class="muted">未配置限额</div>';
  }

  function renderFlows(flows) {
    const protoName = (p) => (p === 6 ? 'TCP' : p === 17 ? 'UDP' : p === 1 ? 'ICMP' : p === 58 ? 'ICMPv6' : String(p));
    $('flows-tbody').innerHTML = (flows || []).map((f) => {
      const devLabel = f.device_name || f.device_id || '-';
      const originSub = f.origin_edge_id ? ` (${f.origin_edge_id})` : '';
      const tagHtml = (f.device_tags && f.device_tags.length)
        ? f.device_tags.map((t) => `<span class="badge b-neutral">${esc(t)}</span>`).join(' ')
        : '<span class="muted">无</span>';
      const dstTxt = fmtAddrPort(f.dst, f.dst_port) + (f.domain_hint ? ` [${f.domain_hint}]` : '');
      const exitTxt = f.exit_display || (`#${f.egress_id || 0} (e${f.egress_epoch || 0})`);
      const ruleTxt = f.matched_rule || f.rule_id || '-';
      return `
      <tr class="mono">
        <td>${esc(f.id)}</td>
        <td>${esc(devLabel + originSub)}</td>
        <td>${tagHtml}</td>
        <td>${esc(protoName(f.proto))}</td>
        <td>${esc(fmtAddrPort(f.src, f.src_port))} → ${esc(dstTxt)}</td>
        <td>${esc(f.policy_name || 'default')}</td>
        <td>${esc(ruleTxt)}</td>
        <td>${esc(exitTxt)}</td>
        <td>${fmtBytes(f.rx_bytes)} / ${fmtBytes(f.tx_bytes)}</td>
        <td><button class="btn btn-sm" data-close-flow="${esc(f.id)}">关闭</button></td>
      </tr>
    `;
    }).join('') || '<tr><td colspan="10" class="muted">暂无活跃流</td></tr>';
  }

  function renderDevices(devices) {
    $('devices-tbody').innerHTML = (devices || []).map((d) => {
      const nameStr = d.device_id ? `${d.name || d.device_id} (${d.device_id})` : (d.name || '未登记设备');
      const tagsHtml = (d.tags && d.tags.length)
        ? d.tags.map((t) => `<span class="badge b-ok">${esc(t)}</span>`).join(' ')
        : '<span class="muted">默认</span>';
      const ips = (d.observed_ips && d.observed_ips.length) ? d.observed_ips.join(', ') : ((d.bound_ips || []).join(', ') || '-');
      const mac = d.observed_mac || ((d.bound_macs || []).join(', ')) || '-';
      const action = d.device_id
        ? `<button class="btn btn-sm" data-close-device="${esc(d.device_id)}" data-origin-edge="${esc(d.origin_edge_id || '')}">切断旧连接</button>`
        : '<span class="muted">-</span>';
      return `
      <tr class="mono">
        <td>${esc(d.origin_edge_id || '-')}</td>
        <td>${esc(nameStr)}</td>
        <td>${tagsHtml}</td>
        <td>${esc(ips)} / ${esc(mac)}</td>
        <td>${action}</td>
      </tr>
    `;
    }).join('') || '<tr><td colspan="5" class="muted">暂无已登记或观测设备</td></tr>';
  }

  function renderRelays(relays) {
    $('relays-tbody').innerHTML = (relays || []).map((r) => {
      const failLabel = r.on_failure === 'fallback'
        ? `fallback → ${r.fallback_target || '-'}`
        : (r.on_failure || 'reject');
      return `
      <tr class="mono">
        <td>${esc(r.name)}</td>
        <td>${esc(r.display_name || r.name)}</td>
        <td>${r.connected ? '<span class="badge b-ok">CONNECTED</span>' : stateBadge(r.state || 'DISCONNECTED')}</td>
        <td>${esc(r.active_paths || 0)}</td>
        <td>${esc(r.active_flows || 0)}</td>
        <td>${esc(failLabel)}</td>
      </tr>
    `;
    }).join('') || '<tr><td colspan="6" class="muted">当前节点未配置下一跳中继</td></tr>';
  }

  function renderRules(rules) {
    $('rules-tbody').innerHTML = (rules || []).map((r) => {
      const target = r.action === 'direct'
        ? (r.direct_wan_id ? 'WAN #' + esc(r.direct_wan_id) : '本地直连')
        : (r.egress_group ? esc(r.egress_group) : (r.egress_id ? '#' + esc(r.egress_id) : '-'));
      const hosts = [].concat(r.domains || [], r.snis || []);
      const hostTxt = hosts.length ? esc(hosts.slice(0, 3).join(', ') + (hosts.length > 3 ? '…' : '')) : '-';
      const tierTxt = r.policy ? esc(r.policy) : ('Tier ' + esc(r.tier));
      return `
      <tr class="mono">
        <td>${tierTxt}</td>
        <td>${esc(r.id)}</td>
        <td>${esc(r.priority)}</td>
        <td>${esc(r.action)}</td>
        <td>${target}</td>
        <td>${hostTxt}</td>
        <td>${esc(r.class || 'default')}</td>
        <td>${esc(r.hits)}</td>
      </tr>
    `;
    }).join('') || '<tr><td colspan="8" class="muted">无自定义规则</td></tr>';
  }

  function renderEvents(events) {
    $('events-tbody').innerHTML = (events || []).slice().reverse().map((ev) => `
      <tr>
        <td class="mono">${new Date(num(ev.timestamp) * 1000).toLocaleTimeString()}</td>
        <td>${ev.severity === 'warn' ? '<span class="badge b-warn">WARN</span>' : ev.severity === 'error' ? '<span class="badge b-err">ERR</span>' : '<span class="badge b-neutral">INFO</span>'}</td>
        <td class="mono">${esc(ev.category)}</td>
        <td>${esc(ev.message)}</td>
      </tr>
    `).join('') || '<tr><td colspan="4" class="muted">暂无事件</td></tr>';
  }

  async function loadConfig() {
    try {
      const cfg = await apiGet('/api/v1/config');
      $('config-editor').value = JSON.stringify(cfg, null, 2);
      if (window.__nexoraRemote && window.__nexoraRemote.populateEdgeQuick) {
        window.__nexoraRemote.populateEdgeQuick(cfg);
      }
    } catch (e) { showFeedback('读取失败: ' + e.message); }
  }

  async function loadNetplan() {
    try {
      const plan = await apiGet('/api/v1/netplan');
      const lines = [
        '# nftables 规则集',
        plan.nft_ruleset || '',
        '# iproute2 命令',
        ...(plan.ip_commands || []),
        '',
        '# 回滚命令',
        ...(plan.rollback_commands || []),
      ];
      $('netplan-preview').textContent = lines.join('\n');
    } catch (e) {
      $('netplan-preview').textContent = '获取失败: ' + e.message;
    }
  }

  function showFeedback(msg) {
    const box = $('reload-feedback');
    box.textContent = msg;
    box.classList.remove('hidden');
  }

  function formatDiffSummary(diff) {
    if (!diff) return '';
    const parts = [
      `changed=${(diff.changed_domains || []).join(',') || 'none'}`,
      `requires_session_restart=${Boolean(diff.requires_session_restart)}`,
      `requires_daemon_restart=${Boolean(diff.requires_daemon_restart)}`,
    ];
    if (diff.warnings && diff.warnings.length) {
      parts.push('warnings=' + diff.warnings.join('; '));
    }
    return parts.join(' | ');
  }

  $('btn-token').addEventListener('click', () => {
    const next = window.prompt('输入管理接口 Bearer Token（留空可清除）:', '');
    if (next === null) return;
    setToken(next.trim());
    triggerPollNow();
  });

  $('btn-cfg-load').addEventListener('click', loadConfig);
  $('btn-cfg-validate').addEventListener('click', async () => {
    try {
      const res = await apiPost('/api/v1/config/validate', $('config-editor').value);
      const prefix = res && res.valid ? '校验通过' : '校验未通过';
      showFeedback(`${prefix}: valid=${Boolean(res && res.valid)} | ${formatDiffSummary(res)}`);
    } catch (e) { showFeedback('校验失败: ' + e.message); }
  });
  $('btn-cfg-apply').addEventListener('click', async () => {
    try {
      const res = await apiPost('/api/v1/config/reload', $('config-editor').value);
      showFeedback(`热更新完成: ${formatDiffSummary(res.diff)}`);
      triggerPollNow();
    } catch (e) { showFeedback('热更新失败: ' + e.message); }
  });
  $('btn-netplan-refresh').addEventListener('click', loadNetplan);
  $('btn-rekey').addEventListener('click', async () => {
    try {
      await apiPost('/api/v1/session/rekey', {});
      triggerPollNow();
    } catch (e) { alert('轮换失败: ' + e.message); }
  });
  $('btn-diag').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/v1/diagnostics', { cache: 'no-store', headers: authHeaders() });
      if (res.status === 401) throw new Error('未授权 (HTTP 401)，请先配置访问令牌');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'nexora-diagnostics.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      alert('导出诊断失败: ' + e.message);
    }
  });

  let pollTimer = null;
  let pollInFlight = false;

  function schedulePoll() {
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = setTimeout(poll, 1000);
  }

  function triggerPollNow() {
    if (pollTimer) clearTimeout(pollTimer);
    poll();
  }

  async function poll() {
    if (pollInFlight) return;
    pollInFlight = true;
    try {
      const [st, hist, flows, rules, devices, relays, events] = await Promise.all([
        apiGet('/api/v1/status'),
        apiGet('/api/v1/history'),
        apiGet('/api/v1/flows?limit=128'),
        apiGet('/api/v1/rules'),
        apiGet('/api/v1/devices'),
        apiGet('/api/v1/relays'),
        apiGet('/api/v1/events'),
      ]);
      const dot = $('conn-state');
      dot.textContent = '在线';
      dot.className = 'status-dot ok';
      const pts = hist.points || [];
      renderStatus(st, pts);
      renderThroughputChart(pts);
      renderRTTChart(pts);
      renderFlows(flows.flows);
      renderDevices(devices.devices);
      renderRelays(relays.relays);
      renderRules(rules.rules);
      renderEvents(events.events);
    } catch (e) {
      const dot = $('conn-state');
      if (e && e.status === 401) {
        dot.textContent = '需令牌';
        dot.className = 'status-dot err';
        $('paths-tbody').innerHTML = '<tr><td colspan="12" class="muted">未授权，请配置访问令牌</td></tr>';
        $('sessions-tbody').innerHTML = '<tr><td colspan="7" class="muted">未授权，请配置访问令牌</td></tr>';
        $('flows-tbody').innerHTML = '<tr><td colspan="10" class="muted">未授权，请配置访问令牌</td></tr>';
        $('devices-tbody').innerHTML = '<tr><td colspan="5" class="muted">未授权，请配置访问令牌</td></tr>';
        $('relays-tbody').innerHTML = '<tr><td colspan="6" class="muted">未授权，请配置访问令牌</td></tr>';
        $('rules-tbody').innerHTML = '<tr><td colspan="8" class="muted">未授权，请配置访问令牌</td></tr>';
        $('events-tbody').innerHTML = '<tr><td colspan="4" class="muted">未授权，请配置访问令牌</td></tr>';
      } else {
        dot.textContent = '离线';
        dot.className = 'status-dot err';
      }
    } finally {
      pollInFlight = false;
      schedulePoll();
    }
  }

  window.__nexora = {
    apiGet,
    apiPost,
    esc,
    num,
    fmtBytes,
    fmtAddrPort,
    stateBadge,
    formatDiffSummary,
    showFeedback,
    loadConfig,
    triggerPollNow,
  };

  poll();
})();
