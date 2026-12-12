(() => {
  const nx = window.__nexora;
  if (!nx) return;
  const { apiGet, apiPost, esc, num, fmtBytes, fmtAddrPort, stateBadge, formatDiffSummary, showFeedback, triggerPollNow } = nx;
  const $ = (id) => document.getElementById(id);

  let targets = [];
  let selectedTarget = null;
  let remoteCfg = null;
  let remoteMeta = null;
  let edgeCfgCache = null;

  const SAMPLE_MIHOMO_YAML = `rules:
  - MATCH,DIRECT

sub-rules:
  cn-direct-hk:
    - GEOSITE,cn,DIRECT
    - GEOIP,CN,DIRECT,no-resolve
    - MATCH,HK-NEXT

  hk-only:
    - MATCH,HK-NEXT
`;

  function splitCSV(v) {
    return String(v || '').split(',').map((s) => s.trim()).filter(Boolean);
  }

  function splitLines(v) {
    return String(v || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  }

  function joinCSV(arr) {
    return Array.isArray(arr) ? arr.join(', ') : '';
  }

  function joinLines(arr) {
    return Array.isArray(arr) ? arr.join('\n') : '';
  }

  function setRMFeedback(msg, kind) {
    const box = $('rm-feedback');
    if (!box) return;
    box.textContent = msg;
    box.className = 'feedback-box' + (kind === 'ok' ? ' feedback-ok' : kind === 'err' ? ' feedback-err' : '');
    box.classList.remove('hidden');
  }

  function clearRMFeedback() {
    const box = $('rm-feedback');
    if (box) box.classList.add('hidden');
  }

  function targetURL(subPath, extraQuery) {
    if (!selectedTarget) return '';
    const base = '/api/v1/gateways/' + encodeURIComponent(selectedTarget.id) + '/' + subPath;
    const q = [];
    if (selectedTarget.relay_name) q.push('relay=' + encodeURIComponent(selectedTarget.relay_name));
    if (extraQuery) q.push(extraQuery);
    return q.length ? (base + '?' + q.join('&')) : base;
  }

  // Subtab navigation inside Remote Gateway tab
  const subtabsEl = $('rm-subtabs');
  if (subtabsEl) {
    subtabsEl.querySelectorAll('.subtab').forEach((btn) => {
      btn.addEventListener('click', () => {
        subtabsEl.querySelectorAll('.subtab').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('#tab-remote .subpanel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        const panel = $('rm-sub-' + btn.dataset.subtab);
        if (panel) panel.classList.add('active');
        if (btn.dataset.subtab === 'runtime') loadRemoteRuntime();
        if (btn.dataset.subtab === 'json' && remoteCfg) syncFormsToJSON();
      });
    });
  }

  function renderMetaBar(t, meta) {
    const bar = $('rm-meta-bar');
    if (!bar) return;
    if (!t) {
      bar.innerHTML = '<div class="kv-item">尚未发现远程服务端，请先在客户端配置中设置 Gateway 连接参数。</div>';
      return;
    }
    const connBadge = t.connected ? '<span class="badge b-ok">已连接</span>' : '<span class="badge b-err">未连接</span>';
    let authHtml = '<span class="badge b-neutral">未知</span>';
    if (t.allow_remote_mgmt === true) authHtml = '<span class="badge b-ok">已授权远端管理</span>';
    else if (t.allow_remote_mgmt === false) authHtml = '<span class="badge b-warn">服务端未授权 (peers[].allow_remote_mgmt=false)</span>';
    else if (t.probe_error) authHtml = '<span class="badge b-err">' + esc(t.probe_error) + '</span>';

    const persistTxt = meta && meta.persist_supported
      ? (esc(meta.config_path || '支持') + ' (自动持久化)')
      : (t.persist_supported ? '支持持久化' : '仅内存热更新');

    bar.innerHTML = `
      <div class="kv-item"><div><strong>节点</strong>: ${esc(t.name)} (${esc(t.node_id || t.id)})</div><div class="muted">状态: ${connBadge} | 活跃路径: ${esc(t.active_paths || 0)} | 版本: ${esc(t.version || '-')}</div></div>
      <div class="kv-item"><div><strong>远端权限</strong>: ${authHtml}</div><div class="muted">配置版本: v${esc((meta && meta.config && meta.config.version) || t.config_version || '-')} | 存储: ${persistTxt}</div></div>
    `;
  }

  async function refreshTargets(autoLoad) {
    const sel = $('rm-target-select');
    if (!sel) return;
    try {
      const prevKey = selectedTarget ? (selectedTarget.id + '|' + (selectedTarget.relay_name || '')) : '';
      const resp = await apiGet('/api/v1/gateways');
      targets = (resp && resp.targets) || [];
      sel.innerHTML = '';
      if (!targets.length) {
        sel.innerHTML = '<option value="">无可用远程服务端</option>';
        selectedTarget = null;
        renderMetaBar(null, null);
        return;
      }
      let chosenIdx = 0;
      targets.forEach((t, idx) => {
        const key = t.id + '|' + (t.relay_name || '');
        if (key === prevKey) chosenIdx = idx;
        const opt = document.createElement('option');
        opt.value = String(idx);
        const hopTag = t.kind === 'relay' ? '[下一跳] ' : '[主服务端] ';
        const stTxt = t.connected ? '在线' : '离线';
        opt.textContent = `${hopTag}${t.name} (${stTxt})`;
        sel.appendChild(opt);
      });
      sel.value = String(chosenIdx);
      selectedTarget = targets[chosenIdx];
      renderMetaBar(selectedTarget, remoteMeta);
      if (autoLoad && selectedTarget && selectedTarget.connected) {
        await loadRemoteConfig();
      }
    } catch (e) {
      setRMFeedback('获取远程服务端列表失败: ' + e.message, 'err');
    }
  }

  // --- Tag Bindings Table ---
  function renderTagBindings(list) {
    const tb = $('rm-bindings-tbody');
    if (!tb) return;
    const rows = Array.isArray(list) ? list : [];
    tb.innerHTML = rows.map((b, idx) => `
      <tr data-bind-idx="${idx}">
        <td><input class="table-input mono" data-f="id" value="${esc(b.id || '')}" placeholder="bind-1"></td>
        <td><input class="table-input mono" style="width:64px;min-width:64px;" type="number" data-f="priority" value="${esc(b.priority ?? 100)}"></td>
        <td><input class="table-input mono" data-f="origin_edges" value="${esc(joinCSV(b.origin_edges))}" placeholder="留空不限"></td>
        <td><input class="table-input mono" data-f="require_tags" value="${esc(joinCSV(b.require_tags))}" placeholder="smart-route"></td>
        <td><input class="table-input mono" data-f="any_tags" value="${esc(joinCSV(b.any_tags))}" placeholder=""></td>
        <td><input class="table-input mono" data-f="exclude_tags" value="${esc(joinCSV(b.exclude_tags))}" placeholder=""></td>
        <td><input class="table-input mono" data-f="policy" value="${esc(b.policy || '')}" placeholder="cn-direct-hk"></td>
        <td><button class="btn btn-sm btn-danger" data-del-bind="${idx}">删除</button></td>
      </tr>
    `).join('') || '<tr><td colspan="8" class="muted">暂无标签绑定（全部设备将走默认 rules）</td></tr>';
  }

  function collectTagBindings() {
    const tb = $('rm-bindings-tbody');
    if (!tb) return [];
    const out = [];
    tb.querySelectorAll('tr[data-bind-idx]').forEach((tr) => {
      const get = (f) => {
        const el = tr.querySelector(`[data-f="${f}"]`);
        return el ? el.value.trim() : '';
      };
      const id = get('id');
      const policy = get('policy');
      if (!id && !policy) return;
      const item = {
        id: id || ('bind-' + (out.length + 1)),
        priority: parseInt(get('priority'), 10) || 100,
        policy: policy || 'default',
      };
      const oe = splitCSV(get('origin_edges'));
      const rq = splitCSV(get('require_tags'));
      const an = splitCSV(get('any_tags'));
      const ex = splitCSV(get('exclude_tags'));
      if (oe.length) item.origin_edges = oe;
      if (rq.length) item.require_tags = rq;
      if (an.length) item.any_tags = an;
      if (ex.length) item.exclude_tags = ex;
      out.push(item);
    });
    return out;
  }

  // --- Relays Cards Editor ---
  function renderRelaysEditor(list) {
    const wrap = $('rm-relays-editor');
    if (!wrap) return;
    const relays = Array.isArray(list) ? list : [];
    if (!relays.length) {
      wrap.innerHTML = '<div class="muted">当前服务端未配置下一跳中继（可点右上角“+ 新增下一跳节点”添加如香港节点 HK-NEXT）。</div>';
      return;
    }
    wrap.innerHTML = relays.map((rl, idx) => {
      const gw = rl.gateway || {};
      const id = rl.identity || {};
      return `
      <div class="relay-card" data-relay-idx="${idx}">
        <div class="card-head">
          <h2>中继目标 #${idx + 1}: <span class="mono">${esc(rl.name || '未命名')}</span></h2>
          <button class="btn btn-sm btn-danger" data-del-relay="${idx}">移除节点</button>
        </div>
        <div class="form-grid">
          <div class="field"><label>目标代号 (rules 引用名)</label><input class="input mono" data-rf="name" value="${esc(rl.name || '')}" placeholder="HK-NEXT"></div>
          <div class="field"><label>界面展示名</label><input class="input" data-rf="display_name" value="${esc(rl.display_name || '')}" placeholder="香港节点 (HK-NEXT)"></div>
          <div class="field-check"><input type="checkbox" data-rf="enabled" ${rl.enabled ? 'checked' : ''}><label>启用此中继</label></div>
          <div class="field"><label>下一跳 Bootstrap TCP (host:port)</label><input class="input mono" data-rf="bootstrap_addr" value="${esc(gw.bootstrap_addr || '')}" placeholder="hk.example.com:4433"></div>
          <div class="field"><label>下一跳 UDP 端点 (逗号分隔)</label><input class="input mono" data-rf="udp_endpoints" value="${esc(joinCSV(gw.udp_endpoints))}" placeholder="hk.example.com:4433"></div>
          <div class="field"><label>地址族 / TCP 降级</label>
            <div style="display:flex;gap:8px;align-items:center;">
              <select class="select" data-rf="addr_family" style="width:90px;">
                <option value="4" ${gw.addr_family === 6 ? '' : 'selected'}>IPv4</option>
                <option value="6" ${gw.addr_family === 6 ? 'selected' : ''}>IPv6</option>
              </select>
              <label style="font-size:12px;"><input type="checkbox" data-rf="allow_tcp_fallback" ${gw.allow_tcp_fallback ? 'checked' : ''}> TCP 降级</label>
            </div>
          </div>
          <div class="field"><label>目标 Egress ID / Epoch</label>
            <div style="display:flex;gap:6px;">
              <input class="input mono" type="number" data-rf="egress_id" value="${esc(rl.egress_id || 1)}">
              <input class="input mono" type="number" data-rf="egress_epoch" value="${esc(rl.egress_epoch || 1)}">
            </div>
          </div>
          <div class="field"><label>中继不可用时失败策略 (on_failure)</label>
            <select class="select" data-rf="on_failure">
              <option value="reject" ${(rl.on_failure || 'reject') === 'reject' ? 'selected' : ''}>reject（闭环拒绝，防泄漏）</option>
              <option value="fallback" ${rl.on_failure === 'fallback' ? 'selected' : ''}>fallback（切到备选中继）</option>
              <option value="direct" ${rl.on_failure === 'direct' ? 'selected' : ''}>direct（显式允许回退当前节点直出）</option>
            </select>
          </div>
          <div class="field"><label>备选中继目标 (fallback_target)</label><input class="input mono" data-rf="fallback_target" value="${esc(rl.fallback_target || '')}" placeholder="JP-BACKUP"></div>
          <div class="field"><label>中继凭据 KeyRef</label><input class="input mono" data-rf="key_ref" value="${esc(id.key_ref || '')}" placeholder="main-to-hk"></div>
          <div class="field"><label>中继 EdgeID (32 hex)</label><input class="input mono" data-rf="edge_id" value="${esc(id.edge_id || '')}"></div>
          <div class="field"><label>中继 GatewayID (32 hex)</label><input class="input mono" data-rf="gateway_id" value="${esc(id.gateway_id || '')}"></div>
          <div class="field"><label>中继 Handle (16 hex)</label><input class="input mono" data-rf="handle" value="${esc(id.handle || '')}"></div>
          <div class="field"><label>中继 PSK (保持 ***redacted*** 不改原密钥)</label><input class="input mono" data-rf="psk" value="${esc(id.psk || '')}"></div>
          <div class="field"><label>允许转发源网段 (逗号分隔 CIDR)</label><input class="input mono" data-rf="allowed_prefixes" value="${esc(joinCSV(id.allowed_prefixes))}" placeholder="192.168.1.0/24"></div>
        </div>
      </div>
    `;
    }).join('');
  }

  function collectRelaysEditor(prevRelays) {
    const wrap = $('rm-relays-editor');
    if (!wrap) return prevRelays || [];
    const out = [];
    wrap.querySelectorAll('.relay-card[data-relay-idx]').forEach((card) => {
      const idx = parseInt(card.dataset.relayIdx, 10);
      const base = (Array.isArray(prevRelays) && prevRelays[idx]) ? JSON.parse(JSON.stringify(prevRelays[idx])) : {};
      const val = (f) => {
        const el = card.querySelector(`[data-rf="${f}"]`);
        return el ? el.value.trim() : '';
      };
      const chk = (f) => {
        const el = card.querySelector(`[data-rf="${f}"]`);
        return el ? Boolean(el.checked) : false;
      };
      const name = val('name');
      if (!name) return;
      base.name = name;
      base.display_name = val('display_name') || name;
      base.enabled = chk('enabled');
      base.egress_id = parseInt(val('egress_id'), 10) || 1;
      base.egress_epoch = parseInt(val('egress_epoch'), 10) || 1;
      base.on_failure = val('on_failure') || 'reject';
      base.fallback_target = val('fallback_target');
      base.gateway = Object.assign({}, base.gateway || {}, {
        id: (base.gateway && base.gateway.id) || name,
        name: base.display_name,
        bootstrap_addr: val('bootstrap_addr'),
        udp_endpoints: splitCSV(val('udp_endpoints')),
        addr_family: parseInt(val('addr_family'), 10) || 4,
        allow_tcp_fallback: chk('allow_tcp_fallback'),
        enabled: base.enabled,
      });
      base.identity = Object.assign({}, base.identity || {}, {
        key_ref: val('key_ref') || name,
        edge_id: val('edge_id'),
        gateway_id: val('gateway_id'),
        handle: val('handle'),
        psk: val('psk'),
        network_domain: (base.identity && base.identity.network_domain) || 1,
        allowed_egresses: (base.identity && base.identity.allowed_egresses && base.identity.allowed_egresses.length) ? base.identity.allowed_egresses : [base.egress_id],
        allowed_prefixes: splitCSV(val('allowed_prefixes')),
      });
      out.push(base);
    });
    return out;
  }

  // --- Peers Table ---
  function renderPeersEditor(peers) {
    const tb = $('rm-peers-tbody');
    if (!tb) return;
    const list = Array.isArray(peers) ? peers : [];
    tb.innerHTML = list.map((p, idx) => `
      <tr data-peer-idx="${idx}">
        <td class="mono">${esc(p.key_ref || '')}</td>
        <td class="mono">${esc((p.edge_id || '').slice(0, 12))}…</td>
        <td><input class="table-input mono" data-pf="allowed_tags" value="${esc(joinCSV(p.allowed_tags))}" placeholder="smart-route, hk-only"></td>
        <td><input class="table-input mono" data-pf="default_tags" value="${esc(joinCSV(p.default_tags))}" placeholder=""></td>
        <td><input class="table-input mono" data-pf="allowed_relay_targets" value="${esc(joinCSV(p.allowed_relay_targets))}" placeholder="留空表示全部允许"></td>
        <td><input type="checkbox" data-pf="require_flow_context" ${p.require_flow_context ? 'checked' : ''}></td>
        <td><input type="checkbox" data-pf="allow_remote_mgmt" ${p.allow_remote_mgmt ? 'checked' : ''}></td>
      </tr>
    `).join('') || '<tr><td colspan="7" class="muted">无 Peer 记录</td></tr>';
  }

  function collectPeersEditor(prevPeers) {
    const tb = $('rm-peers-tbody');
    if (!tb || !Array.isArray(prevPeers)) return prevPeers || [];
    const out = prevPeers.map((p) => JSON.parse(JSON.stringify(p)));
    tb.querySelectorAll('tr[data-peer-idx]').forEach((tr) => {
      const idx = parseInt(tr.dataset.peerIdx, 10);
      if (!out[idx]) return;
      const val = (f) => {
        const el = tr.querySelector(`[data-pf="${f}"]`);
        return el ? el.value.trim() : '';
      };
      const chk = (f) => {
        const el = tr.querySelector(`[data-pf="${f}"]`);
        return el ? Boolean(el.checked) : false;
      };
      out[idx].allowed_tags = splitCSV(val('allowed_tags'));
      out[idx].default_tags = splitCSV(val('default_tags'));
      out[idx].allowed_relay_targets = splitCSV(val('allowed_relay_targets'));
      out[idx].require_flow_context = chk('require_flow_context');
      out[idx].allow_remote_mgmt = chk('allow_remote_mgmt');
    });
    return out;
  }

  function populateRemoteForms(cfg, effectiveYAML) {
    if (!cfg) return;
    const mh = cfg.mihomo || {};
    $('rm-mh-enabled').checked = Boolean(mh.enabled);
    $('rm-mh-direct-label').value = mh.default_direct_label || '';
    $('rm-mh-unmatched').value = mh.unmatched_action || 'reject';
    $('rm-mh-geoip-mmdb').value = mh.geoip_mmdb || '';
    $('rm-mh-geoip-dat').value = mh.geoip_dat || '';
    $('rm-mh-geosite-dat').value = mh.geosite_dat || '';
    renderTagBindings(mh.tag_bindings || []);

    let yamlText = mh.rules_yaml || effectiveYAML || '';
    if (!yamlText && ((mh.rules && mh.rules.length) || (mh.sub_rules && Object.keys(mh.sub_rules).length))) {
      const lines = [];
      if (mh.rules && mh.rules.length) {
        lines.push('rules:');
        mh.rules.forEach((r) => lines.push('  - ' + r));
      }
      if (mh.sub_rules && Object.keys(mh.sub_rules).length) {
        lines.push('', 'sub-rules:');
        Object.keys(mh.sub_rules).sort().forEach((k) => {
          lines.push('  ' + k + ':');
          (mh.sub_rules[k] || []).forEach((r) => lines.push('    - ' + r));
        });
      }
      yamlText = lines.join('\n') + '\n';
    }
    $('rm-mh-yaml').value = yamlText;
    const note = $('rm-rules-file-note');
    if (note) {
      if (mh.rules_file && !mh.rules_yaml) {
        note.textContent = `当前服务端正在加载外部规则文件 ${mh.rules_file}（已自动读取到下方编辑框）。修改并应用后将转为内联规则保存并热生效。`;
      } else {
        note.textContent = '直接编辑服务端 rules、sub-rules 与 rule-providers。提交后自动校验目标中继、规则语法与环路并热生效，无需重启服务端。';
      }
    }

    const d = cfg.dns || {};
    $('rm-dns-enabled').checked = Boolean(d.enabled);
    $('rm-dns-listen').value = d.listen_addr || '';
    $('rm-dns-proto').value = d.protocol || 'both';
    $('rm-dns-min-ttl').value = d.min_ttl_sec || 30;
    $('rm-dns-max-ttl').value = d.max_ttl_sec || 3600;
    $('rm-dns-upstreams').value = joinLines(d.upstreams && d.upstreams.length ? d.upstreams : d.direct_upstreams);
    $('rm-dns-allow').value = joinLines(d.allow_sources);

    renderRelaysEditor(cfg.relays || []);
    renderPeersEditor(cfg.peers || []);

    const b = cfg.gateway_budget || {};
    $('rm-bud-mode').value = b.metering_mode || 'per_direction';
    $('rm-bud-rx').value = b.rx_cap_bps || 0;
    $('rm-bud-tx').value = b.tx_cap_bps || 0;
    $('rm-bud-comb').value = b.combined_bps || 0;
    $('rm-bud-res').value = b.reserved_bps || 0;

    const rec = cfg.recovery || {};
    $('rm-rec-attempts').value = rec.max_attempts ?? 1;
    $('rm-rec-deadline').value = rec.deadline_ms ?? 150;

    $('rm-json-editor').value = JSON.stringify(cfg, null, 2);
  }

  function buildCandidateFromForms() {
    if (!remoteCfg) return null;
    const out = JSON.parse(JSON.stringify(remoteCfg));

    // Mihomo
    const mh = Object.assign({}, out.mihomo || {});
    mh.enabled = $('rm-mh-enabled').checked;
    mh.default_direct_label = $('rm-mh-direct-label').value.trim();
    mh.unmatched_action = $('rm-mh-unmatched').value || 'reject';
    mh.geoip_mmdb = $('rm-mh-geoip-mmdb').value.trim();
    mh.geoip_dat = $('rm-mh-geoip-dat').value.trim();
    mh.geosite_dat = $('rm-mh-geosite-dat').value.trim();
    mh.tag_bindings = collectTagBindings();
    const yamlVal = $('rm-mh-yaml').value;
    if (yamlVal.trim()) {
      mh.rules_yaml = yamlVal;
      // Clear external rules_file & inline arrays when editing unified YAML so rules are never duplicated.
      delete mh.rules_file;
      delete mh.rules;
      delete mh.sub_rules;
      delete mh.rule_providers;
    } else {
      delete mh.rules_yaml;
    }
    out.mihomo = mh;

    // DNS
    const dnsObj = Object.assign({}, out.dns || {});
    dnsObj.enabled = $('rm-dns-enabled').checked;
    dnsObj.listen_addr = $('rm-dns-listen').value.trim();
    dnsObj.protocol = $('rm-dns-proto').value || 'both';
    dnsObj.upstreams = splitLines($('rm-dns-upstreams').value);
    dnsObj.allow_sources = splitLines($('rm-dns-allow').value);
    dnsObj.min_ttl_sec = parseInt($('rm-dns-min-ttl').value, 10) || 30;
    dnsObj.max_ttl_sec = parseInt($('rm-dns-max-ttl').value, 10) || 3600;
    out.dns = dnsObj;

    // Relays & Peers
    out.relays = collectRelaysEditor(out.relays || []);
    out.peers = collectPeersEditor(out.peers || []);

    // Budgets & Recovery
    out.gateway_budget = Object.assign({}, out.gateway_budget || {}, {
      metering_mode: $('rm-bud-mode').value || 'per_direction',
      rx_cap_bps: parseInt($('rm-bud-rx').value, 10) || 0,
      tx_cap_bps: parseInt($('rm-bud-tx').value, 10) || 0,
      combined_bps: parseInt($('rm-bud-comb').value, 10) || 0,
      reserved_bps: parseInt($('rm-bud-res').value, 10) || 0,
    });
    out.recovery = Object.assign({}, out.recovery || {}, {
      max_attempts: parseInt($('rm-rec-attempts').value, 10) || 0,
      deadline_ms: parseInt($('rm-rec-deadline').value, 10) || 150,
    });
    return out;
  }

  function syncFormsToJSON() {
    const built = buildCandidateFromForms();
    if (!built) return;
    remoteCfg = built;
    $('rm-json-editor').value = JSON.stringify(built, null, 2);
  }

  function getActiveRemoteCandidate() {
    const jsonSub = $('rm-sub-json');
    if (jsonSub && jsonSub.classList.contains('active')) {
      return JSON.parse($('rm-json-editor').value);
    }
    const built = buildCandidateFromForms();
    if (built) $('rm-json-editor').value = JSON.stringify(built, null, 2);
    return built;
  }

  async function loadRemoteConfig() {
    if (!selectedTarget) return;
    clearRMFeedback();
    try {
      const resp = await apiGet(targetURL('config'));
      remoteMeta = resp;
      remoteCfg = resp.config;
      renderMetaBar(selectedTarget, remoteMeta);
      populateRemoteForms(remoteCfg, resp.effective_rules_yaml || '');
      setRMFeedback(`已拉取服务端 ${resp.node_id || selectedTarget.id} 配置 (v${remoteCfg.version})`, 'ok');
    } catch (e) {
      setRMFeedback('拉取服务端配置失败: ' + e.message, 'err');
    }
  }

  async function loadRemoteRuntime() {
    if (!selectedTarget || !selectedTarget.connected) return;
    try {
      const [flowsResp, rulesResp, relaysResp] = await Promise.all([
        apiGet(targetURL('flows', 'limit=128')),
        apiGet(targetURL('rules')),
        apiGet(targetURL('relays')),
      ]);
      const flows = (flowsResp && flowsResp.flows) || [];
      $('rm-flows-tbody').innerHTML = flows.map((f) => {
        const dev = esc(f.device_name || f.device_id || '-') + (f.origin_edge_id ? ` <span class="muted">(${esc(f.origin_edge_id)})</span>` : '');
        const tags = (f.device_tags || []).map((t) => `<span class="badge b-neutral">${esc(t)}</span>`).join(' ') || '<span class="muted">-</span>';
        const dst = esc(fmtAddrPort(f.dst, f.dst_port)) + (f.domain_hint ? ` <span class="muted">(${esc(f.domain_hint)})</span>` : '');
        const exitTxt = f.exit_display ? esc(f.exit_display) : ('#' + esc(f.egress_id || 0));
        return `
          <tr class="mono">
            <td>${esc(f.id)}</td>
            <td>${dev}</td>
            <td>${tags}</td>
            <td>${esc(fmtAddrPort(f.src, f.src_port))} → ${dst}</td>
            <td>${esc(f.policy_name || 'default')}</td>
            <td>${esc(f.matched_rule || f.rule_id || '-')}</td>
            <td>${exitTxt}</td>
            <td>${fmtBytes(f.rx_bytes)} / ${fmtBytes(f.tx_bytes)}</td>
            <td><button class="btn btn-sm" data-rm-close-flow="${esc(f.id)}">关闭</button></td>
          </tr>
        `;
      }).join('') || '<tr><td colspan="9" class="muted">服务端当前无活跃连接</td></tr>';

      const rules = (rulesResp && rulesResp.rules) || [];
      $('rm-rules-tbody').innerHTML = rules.map((r) => `
        <tr class="mono">
          <td>${esc(r.policy || 'default')}</td>
          <td>${esc(r.id)}</td>
          <td>${esc(r.action)}</td>
          <td>${esc(r.hits)}</td>
        </tr>
      `).join('') || '<tr><td colspan="4" class="muted">服务端未启用 Mihomo 规则或暂无规则</td></tr>';

      const relays = (relaysResp && relaysResp.relays) || [];
      $('rm-relays-status-tbody').innerHTML = relays.map((rl) => `
        <tr class="mono">
          <td>${esc(rl.name)}</td>
          <td>${esc(rl.display_name || rl.name)}</td>
          <td>${rl.connected ? '<span class="badge b-ok">已连接</span>' : '<span class="badge b-err">离线</span>'}</td>
          <td>${esc(rl.active_paths || 0)}</td>
          <td>${esc(rl.active_flows || 0)}</td>
          <td>${esc(rl.on_failure || 'reject')}</td>
        </tr>
      `).join('') || '<tr><td colspan="6" class="muted">服务端未配置下一跳中继</td></tr>';
    } catch (e) {
      setRMFeedback('刷新服务端运行态失败: ' + e.message, 'err');
    }
  }

  // Wire Remote Gateway buttons & delegated actions
  const selEl = $('rm-target-select');
  if (selEl) {
    selEl.addEventListener('change', () => {
      const idx = parseInt(selEl.value, 10);
      selectedTarget = targets[idx] || null;
      remoteCfg = null;
      remoteMeta = null;
      renderMetaBar(selectedTarget, null);
      if (selectedTarget && selectedTarget.connected) loadRemoteConfig();
    });
  }

  if ($('rm-btn-refresh-targets')) {
    $('rm-btn-refresh-targets').addEventListener('click', () => refreshTargets(true));
  }
  if ($('rm-btn-load')) {
    $('rm-btn-load').addEventListener('click', loadRemoteConfig);
  }
  if ($('rm-btn-refresh-runtime')) {
    $('rm-btn-refresh-runtime').addEventListener('click', loadRemoteRuntime);
  }
  if ($('rm-btn-rekey')) {
    $('rm-btn-rekey').addEventListener('click', async () => {
      if (!selectedTarget) return;
      try {
        await apiPost(targetURL('rekey'), {});
        setRMFeedback('已向服务端发起会话密钥轮换', 'ok');
      } catch (e) {
        setRMFeedback('服务端密钥轮换失败: ' + e.message, 'err');
      }
    });
  }
  if ($('rm-btn-tpl-mihomo')) {
    $('rm-btn-tpl-mihomo').addEventListener('click', () => {
      $('rm-mh-enabled').checked = true;
      $('rm-mh-yaml').value = SAMPLE_MIHOMO_YAML;
      const cur = collectTagBindings();
      if (!cur.length) {
        renderTagBindings([
          { id: 'hk-only-devices', priority: 10, require_tags: ['hk-only'], policy: 'hk-only' },
          { id: 'smart-route-devices', priority: 20, require_tags: ['smart-route'], policy: 'cn-direct-hk' },
        ]);
      }
    });
  }
  if ($('rm-btn-add-binding')) {
    $('rm-btn-add-binding').addEventListener('click', () => {
      const cur = collectTagBindings();
      cur.push({ id: 'bind-' + (cur.length + 1), priority: (cur.length + 1) * 10, require_tags: [], policy: 'default' });
      renderTagBindings(cur);
    });
  }
  if ($('rm-bindings-tbody')) {
    $('rm-bindings-tbody').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-del-bind]');
      if (!btn) return;
      const idx = parseInt(btn.dataset.delBind, 10);
      const cur = collectTagBindings();
      cur.splice(idx, 1);
      renderTagBindings(cur);
    });
  }
  if ($('rm-btn-add-relay')) {
    $('rm-btn-add-relay').addEventListener('click', () => {
      const cur = collectRelaysEditor((remoteCfg && remoteCfg.relays) || []);
      cur.push({
        name: 'HK-NEXT',
        display_name: '香港节点 (HK-NEXT)',
        enabled: true,
        egress_id: 1,
        egress_epoch: 1,
        on_failure: 'reject',
        gateway: { id: 'gw-hk', name: 'HK', bootstrap_addr: '', udp_endpoints: [], addr_family: 4, allow_tcp_fallback: true, enabled: true },
        identity: { key_ref: 'main-to-hk', edge_id: '', gateway_id: '', handle: '', psk: '', network_domain: 1, allowed_egresses: [1], allowed_prefixes: ['192.168.1.0/24'] },
      });
      if (remoteCfg) remoteCfg.relays = cur;
      renderRelaysEditor(cur);
    });
  }
  if ($('rm-relays-editor')) {
    $('rm-relays-editor').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-del-relay]');
      if (!btn) return;
      const idx = parseInt(btn.dataset.delRelay, 10);
      const cur = collectRelaysEditor((remoteCfg && remoteCfg.relays) || []);
      cur.splice(idx, 1);
      if (remoteCfg) remoteCfg.relays = cur;
      renderRelaysEditor(cur);
    });
  }
  if ($('rm-btn-sync-to-json')) {
    $('rm-btn-sync-to-json').addEventListener('click', () => {
      syncFormsToJSON();
      setRMFeedback('已将上方可视化表单同步到完整 JSON 编辑器', 'ok');
    });
  }
  if ($('rm-btn-sync-from-json')) {
    $('rm-btn-sync-from-json').addEventListener('click', () => {
      try {
        const parsed = JSON.parse($('rm-json-editor').value);
        remoteCfg = parsed;
        populateRemoteForms(remoteCfg, '');
        setRMFeedback('已从 JSON 刷新全部可视化表单', 'ok');
      } catch (e) {
        setRMFeedback('JSON 解析失败: ' + e.message, 'err');
      }
    });
  }
  if ($('rm-btn-validate')) {
    $('rm-btn-validate').addEventListener('click', async () => {
      if (!selectedTarget) return;
      try {
        const cand = getActiveRemoteCandidate();
        if (!cand) throw new Error('请先拉取服务端配置');
        const res = await apiPost(targetURL('config/validate'), { config: cand });
        let msg = (res.valid ? '服务端校验通过' : '服务端校验未通过') + ' | ' + formatDiffSummary(res.diff);
        if (res.self_lockout_risk) msg += ' | 警告(自我锁死风险): ' + res.self_lockout_reason;
        setRMFeedback(msg, res.valid && !res.self_lockout_risk ? 'ok' : 'err');
      } catch (e) {
        setRMFeedback('校验失败: ' + e.message, 'err');
      }
    });
  }
  if ($('rm-btn-apply')) {
    $('rm-btn-apply').addEventListener('click', async () => {
      if (!selectedTarget) return;
      try {
        const cand = getActiveRemoteCandidate();
        if (!cand) throw new Error('请先拉取服务端配置');
        const persist = $('rm-persist') ? $('rm-persist').checked : true;
        const res = await apiPost(targetURL('config/apply'), { config: cand, persist });
        let msg = `服务端配置已应用 (v${res.version}) | ${formatDiffSummary(res.diff)}`;
        msg += res.persisted ? ` | 已持久化写入 ${res.config_path}` : (res.persist_warning ? ` | 提示: ${res.persist_warning}` : '');
        setRMFeedback(msg, 'ok');
        await loadRemoteConfig();
      } catch (e) {
        setRMFeedback('应用到服务端失败: ' + e.message, 'err');
      }
    });
  }
  if ($('rm-flows-tbody')) {
    $('rm-flows-tbody').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('[data-rm-close-flow]');
      if (!btn || !selectedTarget) return;
      const fid = Number(btn.dataset.rmCloseFlow);
      if (!fid) return;
      try {
        await apiPost(targetURL('flows/close'), { flow_id: fid });
        await loadRemoteRuntime();
      } catch (e) {
        setRMFeedback('关闭服务端连接失败: ' + e.message, 'err');
      }
    });
  }

  // --- Edge Local Quick Settings (inside tab-config) ---
  function renderEdgeDevicesTable(list) {
    const tb = $('eq-devices-tbody');
    if (!tb) return;
    const rows = Array.isArray(list) ? list : [];
    tb.innerHTML = rows.map((d, idx) => `
      <tr data-edev-idx="${idx}">
        <td><input class="table-input mono" data-ef="id" value="${esc(d.id || '')}" placeholder="device-001"></td>
        <td><input class="table-input" data-ef="name" value="${esc(d.name || '')}" placeholder="MacBook"></td>
        <td><input class="table-input mono" data-ef="tags" value="${esc(joinCSV(d.tags))}" placeholder="smart-route"></td>
        <td><input class="table-input mono" data-ef="macs" value="${esc(joinCSV(d.macs))}" placeholder="aa:bb:cc:dd:ee:ff"></td>
        <td><input class="table-input mono" data-ef="ips" value="${esc(joinCSV(d.ips))}" placeholder="192.168.1.20"></td>
        <td><input type="checkbox" data-ef="require_tag_routing" ${d.require_tag_routing ? 'checked' : ''}></td>
        <td><button class="btn btn-sm btn-danger" data-del-edev="${idx}">删除</button></td>
      </tr>
    `).join('') || '<tr><td colspan="7" class="muted">暂无已登记设备</td></tr>';
  }

  function collectEdgeDevicesTable(prev) {
    const tb = $('eq-devices-tbody');
    if (!tb) return prev || [];
    const out = [];
    tb.querySelectorAll('tr[data-edev-idx]').forEach((tr) => {
      const idx = parseInt(tr.dataset.edevIdx, 10);
      const base = (Array.isArray(prev) && prev[idx]) ? JSON.parse(JSON.stringify(prev[idx])) : {};
      const val = (f) => {
        const el = tr.querySelector(`[data-ef="${f}"]`);
        return el ? el.value.trim() : '';
      };
      const chk = (f) => {
        const el = tr.querySelector(`[data-ef="${f}"]`);
        return el ? Boolean(el.checked) : false;
      };
      const id = val('id');
      if (!id) return;
      base.id = id;
      base.name = val('name') || id;
      base.tags = splitCSV(val('tags'));
      base.macs = splitCSV(val('macs'));
      base.ips = splitCSV(val('ips'));
      base.require_tag_routing = chk('require_tag_routing');
      out.push(base);
    });
    return out;
  }

  function populateEdgeQuick(cfg) {
    edgeCfgCache = cfg;
    const card = $('edge-quick-card');
    if (!card || !cfg) return;
    if (cfg.role !== 'edge') {
      card.classList.add('hidden');
      return;
    }
    card.classList.remove('hidden');
    const pol = cfg.policies || {};
    $('eq-def-action').value = pol.default_action || 'egress';
    $('eq-def-egress').value = pol.default_egress || 1;
    $('eq-def-failclosed').checked = Boolean(pol.default_fail_closed);

    const d = cfg.dns || {};
    $('eq-dns-enabled').checked = Boolean(d.enabled);
    $('eq-dns-listen').value = d.listen_addr || '127.0.0.1:5353';
    $('eq-dns-proto').value = d.protocol || 'both';
    $('eq-dns-direct').value = joinCSV(d.direct_upstreams);
    $('eq-dns-remote').value = joinCSV(d.remote_upstreams);
    $('eq-dns-boot').value = joinCSV(d.bootstrap_upstreams);

    const sn = cfg.sni || {};
    $('eq-sni-enabled').checked = Boolean(sn.enabled);
    $('eq-sni-mode').value = sn.mode || 'observe';
    $('eq-sni-ports').value = joinCSV(sn.ports || [443]);

    renderEdgeDevicesTable(cfg.devices || []);
  }

  function syncEdgeQuickToEditor() {
    let base = edgeCfgCache;
    try {
      const txt = $('config-editor').value.trim();
      if (txt) base = JSON.parse(txt);
    } catch (_) {}
    if (!base) return null;
    const out = JSON.parse(JSON.stringify(base));
    out.policies = Object.assign({}, out.policies || {}, {
      default_action: $('eq-def-action').value || 'egress',
      default_egress: parseInt($('eq-def-egress').value, 10) || 0,
      default_fail_closed: $('eq-def-failclosed').checked,
    });
    out.dns = Object.assign({}, out.dns || {}, {
      enabled: $('eq-dns-enabled').checked,
      listen_addr: $('eq-dns-listen').value.trim(),
      protocol: $('eq-dns-proto').value || 'both',
      direct_upstreams: splitCSV($('eq-dns-direct').value),
      remote_upstreams: splitCSV($('eq-dns-remote').value),
      bootstrap_upstreams: splitCSV($('eq-dns-boot').value),
    });
    out.sni = Object.assign({}, out.sni || {}, {
      enabled: $('eq-sni-enabled').checked,
      mode: $('eq-sni-mode').value || 'observe',
      ports: splitCSV($('eq-sni-ports').value).map((p) => parseInt(p, 10)).filter((n) => n > 0 && n <= 65535),
    });
    out.devices = collectEdgeDevicesTable(out.devices || []);
    edgeCfgCache = out;
    $('config-editor').value = JSON.stringify(out, null, 2);
    return out;
  }

  if ($('btn-eq-add-device')) {
    $('btn-eq-add-device').addEventListener('click', () => {
      const cur = collectEdgeDevicesTable((edgeCfgCache && edgeCfgCache.devices) || []);
      cur.push({ id: 'device-' + String(cur.length + 1).padStart(3, '0'), name: '', tags: [], macs: [], ips: [] });
      if (edgeCfgCache) edgeCfgCache.devices = cur;
      renderEdgeDevicesTable(cur);
    });
  }
  if ($('eq-devices-tbody')) {
    $('eq-devices-tbody').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-del-edev]');
      if (!btn) return;
      const idx = parseInt(btn.dataset.delEdev, 10);
      const cur = collectEdgeDevicesTable((edgeCfgCache && edgeCfgCache.devices) || []);
      cur.splice(idx, 1);
      if (edgeCfgCache) edgeCfgCache.devices = cur;
      renderEdgeDevicesTable(cur);
    });
  }
  if ($('btn-edge-quick-sync')) {
    $('btn-edge-quick-sync').addEventListener('click', () => {
      if (syncEdgeQuickToEditor()) showFeedback('已将本机快捷设置同步到下方 JSON 编辑器');
    });
  }
  if ($('btn-edge-quick-apply')) {
    $('btn-edge-quick-apply').addEventListener('click', async () => {
      const cand = syncEdgeQuickToEditor();
      if (!cand) return;
      try {
        const res = await apiPost('/api/v1/config/reload', JSON.stringify(cand));
        showFeedback('本机热更新完成: ' + formatDiffSummary(res.diff));
        triggerPollNow();
      } catch (e) {
        showFeedback('本机热更新失败: ' + e.message);
      }
    });
  }

  window.__nexoraRemote = {
    onTabActivated: () => refreshTargets(!remoteCfg),
    populateEdgeQuick,
  };
})();
