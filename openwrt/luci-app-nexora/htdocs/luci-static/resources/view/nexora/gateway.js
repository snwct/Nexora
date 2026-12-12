'use strict';
'require view';
'require rpc';
'require ui';

const callGateways = rpc.declare({ object: 'luci.nexora', method: 'gateways', expect: {} });
const callGwConfig = rpc.declare({ object: 'luci.nexora', method: 'gw_config', params: ['gateway', 'relay'], expect: {} });
const callGwValidate = rpc.declare({ object: 'luci.nexora', method: 'gw_validate', params: ['gateway', 'relay', 'config', 'patch'], expect: {} });
const callGwApply = rpc.declare({ object: 'luci.nexora', method: 'gw_apply', params: ['gateway', 'relay', 'config', 'patch', 'persist', 'confirm_self_lockout'], expect: {} });
const callGwFlows = rpc.declare({ object: 'luci.nexora', method: 'gw_flows', params: ['gateway', 'relay', 'limit'], expect: {} });
const callGwRules = rpc.declare({ object: 'luci.nexora', method: 'gw_rules', params: ['gateway', 'relay'], expect: {} });
const callGwRelays = rpc.declare({ object: 'luci.nexora', method: 'gw_relays', params: ['gateway', 'relay'], expect: {} });
const callGwFlowClose = rpc.declare({ object: 'luci.nexora', method: 'gw_flow_close', params: ['gateway', 'relay', 'flow_id', 'origin_edge_id', 'device_id'], expect: {} });
const callGwRekey = rpc.declare({ object: 'luci.nexora', method: 'gw_rekey', params: ['gateway', 'relay'], expect: {} });

const SAMPLE_YAML = [
	'rules:',
	'  - MATCH,DIRECT',
	'',
	'sub-rules:',
	'  cn-direct-hk:',
	'    - GEOSITE,cn,DIRECT',
	'    - GEOIP,CN,DIRECT,no-resolve',
	'    - MATCH,HK-NEXT',
	'',
	'  hk-only:',
	'    - MATCH,HK-NEXT',
	''
].join('\n');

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

function fmtAddrPort(ip, port) {
	const host = ip || '-';
	const p = port || 0;
	return host.indexOf(':') !== -1 ? '[' + host + ']:' + p : host + ':' + p;
}

function fieldRow(label, inputEl, desc) {
	const nodes = [inputEl];
	if (desc) nodes.push(E('div', { class: 'cbi-value-description' }, [desc]));
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title' }, [label]),
		E('div', { class: 'cbi-value-field' }, nodes)
	]);
}

return view.extend({
	load: function() {
		return callGateways().catch((err) => ({ error: String(err), targets: [] }));
	},

	render: function(initialResp) {
		let targets = (initialResp && initialResp.targets) || [];
		let selected = targets.length ? targets[0] : null;
		let remoteCfg = null;
		let remoteMeta = null;

		const targetSelect = E('select', { class: 'cbi-input-select', style: 'min-width:260px;' });
		const statusBanner = E('div', { class: 'cbi-section-descr', style: 'margin-top:8px;' });
		const feedbackBox = E('div', { class: 'alert-message', style: 'display:none;margin:10px 0;' });
		const persistChk = E('input', { type: 'checkbox', checked: 'checked' });

		// Mihomo inputs
		const mhEnabled = E('input', { type: 'checkbox' });
		const mhDirectLabel = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '主节点直出' });
		const mhUnmatched = E('select', { class: 'cbi-input-select' }, [
			E('option', { value: 'reject' }, [_('Reject (fail-closed)')]),
			E('option', { value: 'direct' }, [_('Direct (exit from this server)')])
		]);
		const mhGeoMMDB = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '/etc/nexora/Country.mmdb' });
		const mhGeoIPDat = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '/etc/nexora/geoip.dat' });
		const mhGeoSiteDat = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '/etc/nexora/geosite.dat' });
		const mhRulesNote = E('div', { class: 'cbi-section-descr' });
		const mhYaml = E('textarea', {
			class: 'cbi-input-textarea',
			style: 'width:100%;min-height:240px;font-family:monospace;font-size:12px;',
			spellcheck: 'false'
		});
		const bindingsBody = E('tbody', {});

		// DNS inputs
		const dnsEnabled = E('input', { type: 'checkbox' });
		const dnsListen = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '100.64.200.1:53' });
		const dnsProto = E('select', { class: 'cbi-input-select' }, [
			E('option', { value: 'both' }, [_('UDP + TCP')]),
			E('option', { value: 'udp' }, [_('UDP only')]),
			E('option', { value: 'tcp' }, [_('TCP only')])
		]);
		const dnsUpstreams = E('textarea', {
			class: 'cbi-input-textarea',
			style: 'width:100%;min-height:80px;font-family:monospace;font-size:12px;',
			placeholder: 'udp://1.1.1.1:53\ntcp://8.8.8.8:53'
		});
		const dnsAllow = E('textarea', {
			class: 'cbi-input-textarea',
			style: 'width:100%;min-height:64px;font-family:monospace;font-size:12px;',
			placeholder: '10.99.0.0/24'
		});
		const dnsMinTTL = E('input', { type: 'number', class: 'cbi-input-text', value: '30' });
		const dnsMaxTTL = E('input', { type: 'number', class: 'cbi-input-text', value: '3600' });

		// Relays & Peers & Budget
		const relaysWrap = E('div', {});
		const peersBody = E('tbody', {});
		const budMode = E('select', { class: 'cbi-input-select' }, [
			E('option', { value: 'per_direction' }, [_('Per Direction (RX & TX independent)')]),
			E('option', { value: 'combined_rx_tx' }, [_('Combined RX + TX')]),
			E('option', { value: 'tx_only' }, [_('TX Only')])
		]);
		const budRx = E('input', { type: 'number', class: 'cbi-input-text', value: '0' });
		const budTx = E('input', { type: 'number', class: 'cbi-input-text', value: '0' });
		const budComb = E('input', { type: 'number', class: 'cbi-input-text', value: '0' });
		const budRes = E('input', { type: 'number', class: 'cbi-input-text', value: '0' });
		const recAtt = E('input', { type: 'number', class: 'cbi-input-text', min: '0', max: '4', value: '1' });
		const recDl = E('input', { type: 'number', class: 'cbi-input-text', value: '150' });

		// Advanced JSON
		const jsonArea = E('textarea', {
			class: 'cbi-input-textarea',
			style: 'width:100%;min-height:280px;font-family:monospace;font-size:12px;',
			spellcheck: 'false'
		});
		const jsonDetails = E('details', { style: 'margin-top:12px;' });

		// Runtime tables
		const gwFlowsBody = E('tbody', {});
		const gwRulesBody = E('tbody', {});
		const gwRelaysBody = E('tbody', {});

		const setFeedback = (msg, kind) => {
			feedbackBox.textContent = msg;
			feedbackBox.className = 'alert-message ' + (kind === 'err' ? 'warning' : 'notice');
			feedbackBox.style.display = 'block';
		};

		const renderBanner = () => {
			statusBanner.innerHTML = '';
			if (!selected) {
				statusBanner.appendChild(E('span', {}, [_('No remote Gateway configured or reachable yet. Configure Edge connection parameters in Interfaces & Gateways first.')]));
				return;
			}
			const connTxt = selected.connected ? _('Connected') : _('Offline');
			let authTxt = _('Unknown');
			if (selected.allow_remote_mgmt === true) authTxt = _('Remote Management Authorized');
			else if (selected.allow_remote_mgmt === false) authTxt = _('Remote Management Disabled on Server (set peers[].allow_remote_mgmt=true)');
			else if (selected.probe_error) authTxt = selected.probe_error;

			const persistTxt = remoteMeta && remoteMeta.persist_supported
				? ((remoteMeta.config_path || '') + ' (' + _('persistent') + ')')
				: (selected.persist_supported ? _('Persistent') : _('Memory only'));

			statusBanner.appendChild(E('div', { style: 'font-family:monospace;' }, [
				_('Node: ') + (selected.node_id || selected.id) +
				' | ' + _('Status: ') + connTxt +
				' | ' + _('Active Paths: ') + String(selected.active_paths || 0) +
				' | ' + _('Version: ') + (selected.version || '-') +
				' | ' + _('Config: v') + String((remoteCfg && remoteCfg.version) || selected.config_version || '-') +
				' | ' + _('Permission: ') + authTxt +
				' | ' + _('Storage: ') + persistTxt
			]));
		};

		const populateSelect = () => {
			targetSelect.innerHTML = '';
			if (!targets.length) {
				targetSelect.appendChild(E('option', { value: '' }, [_('No remote Gateway available')]));
				selected = null;
				renderBanner();
				return;
			}
			const prevKey = selected ? (selected.id + '|' + (selected.relay_name || '')) : '';
			let chosenIdx = 0;
			targets.forEach((t, idx) => {
				if ((t.id + '|' + (t.relay_name || '')) === prevKey) chosenIdx = idx;
				const prefix = t.kind === 'relay' ? ('[' + _('Next-Hop') + '] ') : ('[' + _('Gateway') + '] ');
				const st = t.connected ? _('Online') : _('Offline');
				targetSelect.appendChild(E('option', { value: String(idx) }, [prefix + (t.name || t.id) + ' (' + st + ')']));
			});
			targetSelect.value = String(chosenIdx);
			selected = targets[chosenIdx];
			renderBanner();
		};

		// Tag bindings editor
		const renderTagBindings = (list) => {
			bindingsBody.innerHTML = '';
			const arr = Array.isArray(list) ? list : [];
			if (!arr.length) {
				bindingsBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 8 }, [_('No tag bindings configured (all devices use default rules).')])));
				return;
			}
			arr.forEach((b, idx) => {
				const tr = E('tr', { class: 'tr', 'data-bind-row': '1' }, [
					E('td', { class: 'td' }, E('input', { type: 'text', class: 'cbi-input-text', 'data-f': 'id', value: b.id || '', style: 'width:110px;' })),
					E('td', { class: 'td' }, E('input', { type: 'number', class: 'cbi-input-text', 'data-f': 'priority', value: String(b.priority != null ? b.priority : 100), style: 'width:68px;' })),
					E('td', { class: 'td' }, E('input', { type: 'text', class: 'cbi-input-text', 'data-f': 'origin_edges', value: joinCSV(b.origin_edges), style: 'width:110px;' })),
					E('td', { class: 'td' }, E('input', { type: 'text', class: 'cbi-input-text', 'data-f': 'require_tags', value: joinCSV(b.require_tags), style: 'width:120px;' })),
					E('td', { class: 'td' }, E('input', { type: 'text', class: 'cbi-input-text', 'data-f': 'any_tags', value: joinCSV(b.any_tags), style: 'width:110px;' })),
					E('td', { class: 'td' }, E('input', { type: 'text', class: 'cbi-input-text', 'data-f': 'exclude_tags', value: joinCSV(b.exclude_tags), style: 'width:100px;' })),
					E('td', { class: 'td' }, E('input', { type: 'text', class: 'cbi-input-text', 'data-f': 'policy', value: b.policy || '', style: 'width:120px;' })),
					E('td', { class: 'td' }, E('button', {
						class: 'btn cbi-button cbi-button-remove',
						click: () => {
							const cur = collectTagBindings();
							cur.splice(idx, 1);
							renderTagBindings(cur);
						}
					}, [_('Delete')]))
				]);
				bindingsBody.appendChild(tr);
			});
		};

		const collectTagBindings = () => {
			const out = [];
			bindingsBody.querySelectorAll('tr[data-bind-row]').forEach((tr) => {
				const get = (f) => {
					const el = tr.querySelector('[data-f="' + f + '"]');
					return el ? el.value.trim() : '';
				};
				const id = get('id');
				const policy = get('policy');
				if (!id && !policy) return;
				const item = {
					id: id || ('bind-' + (out.length + 1)),
					priority: parseInt(get('priority'), 10) || 100,
					policy: policy || 'default'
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
		};

		// Relays editor
		const renderRelaysEditor = (list) => {
			relaysWrap.innerHTML = '';
			const arr = Array.isArray(list) ? list : [];
			if (!arr.length) {
				relaysWrap.appendChild(E('div', { class: 'cbi-section-descr' }, [_('No outbound next-hop relays configured on this server.')]));
				return;
			}
			arr.forEach((rl, idx) => {
				const gw = rl.gateway || {};
				const id = rl.identity || {};
				const enabledEl = E('input', { type: 'checkbox', 'data-rf': 'enabled' });
				enabledEl.checked = Boolean(rl.enabled);
				const fbEl = E('input', { type: 'checkbox', 'data-rf': 'allow_tcp_fallback' });
				fbEl.checked = Boolean(gw.allow_tcp_fallback);
				const afEl = E('select', { class: 'cbi-input-select', 'data-rf': 'addr_family' }, [
					E('option', { value: '4' }, ['IPv4']),
					E('option', { value: '6' }, ['IPv6'])
				]);
				afEl.value = gw.addr_family === 6 ? '6' : '4';
				const failEl = E('select', { class: 'cbi-input-select', 'data-rf': 'on_failure' }, [
					E('option', { value: 'reject' }, [_('Reject (fail-closed)')]),
					E('option', { value: 'fallback' }, [_('Fallback to backup relay')]),
					E('option', { value: 'direct' }, [_('Explicitly allow direct exit')])
				]);
				failEl.value = rl.on_failure || 'reject';

				const card = E('div', {
					class: 'cbi-section',
					'data-relay-card': String(idx),
					style: 'border:1px solid #ccc;padding:12px;margin-bottom:10px;border-radius:4px;'
				}, [
					E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;' }, [
						E('strong', {}, [_('Next-Hop Relay #') + String(idx + 1) + ': ' + (rl.name || _('unnamed'))]),
						E('button', {
							class: 'btn cbi-button cbi-button-remove',
							click: () => {
								const cur = collectRelaysEditor((remoteCfg && remoteCfg.relays) || []);
								cur.splice(idx, 1);
								if (remoteCfg) remoteCfg.relays = cur;
								renderRelaysEditor(cur);
							}
						}, [_('Remove')])
					]),
					fieldRow(_('Target Name (used in Mihomo rules)'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'name', value: rl.name || '' })),
					fieldRow(_('Display Name'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'display_name', value: rl.display_name || '' })),
					fieldRow(_('Enable Relay'), enabledEl),
					fieldRow(_('Next-Hop Bootstrap TCP (host:port)'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'bootstrap_addr', value: gw.bootstrap_addr || '' })),
					fieldRow(_('Next-Hop UDP Endpoints (comma-separated)'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'udp_endpoints', value: joinCSV(gw.udp_endpoints) })),
					fieldRow(_('Outer Address Family'), afEl),
					fieldRow(_('Allow Explicit TCP Degraded Carrier'), fbEl),
					fieldRow(_('Target Egress ID'), E('input', { type: 'number', class: 'cbi-input-text', 'data-rf': 'egress_id', value: String(rl.egress_id || 1) })),
					fieldRow(_('Target Egress Epoch'), E('input', { type: 'number', class: 'cbi-input-text', 'data-rf': 'egress_epoch', value: String(rl.egress_epoch || 1) })),
					fieldRow(_('Failure Policy (on_failure)'), failEl),
					fieldRow(_('Fallback Relay Target'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'fallback_target', value: rl.fallback_target || '' })),
					fieldRow(_('Relay Credential Label (key_ref)'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'key_ref', value: id.key_ref || '' })),
					fieldRow(_('Relay Edge ID (32 hex)'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'edge_id', value: id.edge_id || '' })),
					fieldRow(_('Relay Gateway ID (32 hex)'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'gateway_id', value: id.gateway_id || '' })),
					fieldRow(_('Relay Handle (16 hex)'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'handle', value: id.handle || '' })),
					fieldRow(_('Relay PSK (keep ***redacted*** to preserve)'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'psk', value: id.psk || '' })),
					fieldRow(_('Allowed Forwarded Source CIDRs (comma-separated)'), E('input', { type: 'text', class: 'cbi-input-text', 'data-rf': 'allowed_prefixes', value: joinCSV(id.allowed_prefixes) }))
				]);
				relaysWrap.appendChild(card);
			});
		};

		const collectRelaysEditor = (prev) => {
			const out = [];
			relaysWrap.querySelectorAll('[data-relay-card]').forEach((card) => {
				const idx = parseInt(card.getAttribute('data-relay-card'), 10);
				const base = (Array.isArray(prev) && prev[idx]) ? JSON.parse(JSON.stringify(prev[idx])) : {};
				const val = (f) => {
					const el = card.querySelector('[data-rf="' + f + '"]');
					return el ? el.value.trim() : '';
				};
				const chk = (f) => {
					const el = card.querySelector('[data-rf="' + f + '"]');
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
					enabled: base.enabled
				});
				base.identity = Object.assign({}, base.identity || {}, {
					key_ref: val('key_ref') || name,
					edge_id: val('edge_id'),
					gateway_id: val('gateway_id'),
					handle: val('handle'),
					psk: val('psk'),
					network_domain: (base.identity && base.identity.network_domain) || 1,
					allowed_egresses: (base.identity && base.identity.allowed_egresses && base.identity.allowed_egresses.length) ? base.identity.allowed_egresses : [base.egress_id],
					allowed_prefixes: splitCSV(val('allowed_prefixes'))
				});
				out.push(base);
			});
			return out;
		};

		// Peers editor
		const renderPeers = (peers) => {
			peersBody.innerHTML = '';
			const list = Array.isArray(peers) ? peers : [];
			if (!list.length) {
				peersBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 7 }, [_('No peers configured.')])));
				return;
			}
			list.forEach((p, idx) => {
				const reqCtx = E('input', { type: 'checkbox', 'data-pf': 'require_flow_context' });
				reqCtx.checked = Boolean(p.require_flow_context);
				const allowRM = E('input', { type: 'checkbox', 'data-pf': 'allow_remote_mgmt' });
				allowRM.checked = Boolean(p.allow_remote_mgmt);
				peersBody.appendChild(E('tr', { class: 'tr', 'data-peer-row': String(idx) }, [
					E('td', { class: 'td' }, [p.key_ref || '-']),
					E('td', { class: 'td' }, [(p.edge_id || '').slice(0, 12) + '...']),
					E('td', { class: 'td' }, E('input', { type: 'text', class: 'cbi-input-text', 'data-pf': 'allowed_tags', value: joinCSV(p.allowed_tags), style: 'width:150px;' })),
					E('td', { class: 'td' }, E('input', { type: 'text', class: 'cbi-input-text', 'data-pf': 'default_tags', value: joinCSV(p.default_tags), style: 'width:120px;' })),
					E('td', { class: 'td' }, E('input', { type: 'text', class: 'cbi-input-text', 'data-pf': 'allowed_relay_targets', value: joinCSV(p.allowed_relay_targets), style: 'width:140px;' })),
					E('td', { class: 'td' }, reqCtx),
					E('td', { class: 'td' }, allowRM)
				]));
			});
		};

		const collectPeers = (prev) => {
			if (!Array.isArray(prev)) return [];
			const out = prev.map((p) => JSON.parse(JSON.stringify(p)));
			peersBody.querySelectorAll('tr[data-peer-row]').forEach((tr) => {
				const idx = parseInt(tr.getAttribute('data-peer-row'), 10);
				if (!out[idx]) return;
				const val = (f) => {
					const el = tr.querySelector('[data-pf="' + f + '"]');
					return el ? el.value.trim() : '';
				};
				const chk = (f) => {
					const el = tr.querySelector('[data-pf="' + f + '"]');
					return el ? Boolean(el.checked) : false;
				};
				out[idx].allowed_tags = splitCSV(val('allowed_tags'));
				out[idx].default_tags = splitCSV(val('default_tags'));
				out[idx].allowed_relay_targets = splitCSV(val('allowed_relay_targets'));
				out[idx].require_flow_context = chk('require_flow_context');
				out[idx].allow_remote_mgmt = chk('allow_remote_mgmt');
			});
			return out;
		};

		const populateForms = (cfg, effectiveYAML) => {
			if (!cfg) return;
			const mh = cfg.mihomo || {};
			mhEnabled.checked = Boolean(mh.enabled);
			mhDirectLabel.value = mh.default_direct_label || '';
			mhUnmatched.value = mh.unmatched_action || 'reject';
			mhGeoMMDB.value = mh.geoip_mmdb || '';
			mhGeoIPDat.value = mh.geoip_dat || '';
			mhGeoSiteDat.value = mh.geosite_dat || '';
			renderTagBindings(mh.tag_bindings || []);

			let yamlTxt = mh.rules_yaml || effectiveYAML || '';
			if (!yamlTxt && ((mh.rules && mh.rules.length) || (mh.sub_rules && Object.keys(mh.sub_rules).length))) {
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
				yamlTxt = lines.join('\n') + '\n';
			}
			mhYaml.value = yamlTxt;
			mhRulesNote.textContent = (mh.rules_file && !mh.rules_yaml)
				? (_('Loaded active rules from server file ') + mh.rules_file + _('; applying saves them inline and reloads live.'))
				: _('Edit native Mihomo rules, sub-rules, and rule-providers directly. Validated and hot-reloaded on the server without restart.');

			const d = cfg.dns || {};
			dnsEnabled.checked = Boolean(d.enabled);
			dnsListen.value = d.listen_addr || '';
			dnsProto.value = d.protocol || 'both';
			dnsUpstreams.value = joinLines(d.upstreams && d.upstreams.length ? d.upstreams : d.direct_upstreams);
			dnsAllow.value = joinLines(d.allow_sources);
			dnsMinTTL.value = String(d.min_ttl_sec || 30);
			dnsMaxTTL.value = String(d.max_ttl_sec || 3600);

			renderRelaysEditor(cfg.relays || []);
			renderPeers(cfg.peers || []);

			const b = cfg.gateway_budget || {};
			budMode.value = b.metering_mode || 'per_direction';
			budRx.value = String(b.rx_cap_bps || 0);
			budTx.value = String(b.tx_cap_bps || 0);
			budComb.value = String(b.combined_bps || 0);
			budRes.value = String(b.reserved_bps || 0);

			const rec = cfg.recovery || {};
			recAtt.value = String(rec.max_attempts != null ? rec.max_attempts : 1);
			recDl.value = String(rec.deadline_ms != null ? rec.deadline_ms : 150);

			jsonArea.value = JSON.stringify(cfg, null, 2);
		};

		const buildCandidate = () => {
			if (!remoteCfg) return null;
			const out = JSON.parse(JSON.stringify(remoteCfg));

			const mh = Object.assign({}, out.mihomo || {});
			mh.enabled = mhEnabled.checked;
			mh.default_direct_label = mhDirectLabel.value.trim();
			mh.unmatched_action = mhUnmatched.value || 'reject';
			mh.geoip_mmdb = mhGeoMMDB.value.trim();
			mh.geoip_dat = mhGeoIPDat.value.trim();
			mh.geosite_dat = mhGeoSiteDat.value.trim();
			mh.tag_bindings = collectTagBindings();
			if (mhYaml.value.trim()) {
				mh.rules_yaml = mhYaml.value;
				delete mh.rules_file;
				delete mh.rules;
				delete mh.sub_rules;
				delete mh.rule_providers;
			} else {
				delete mh.rules_yaml;
			}
			out.mihomo = mh;

			out.dns = Object.assign({}, out.dns || {}, {
				enabled: dnsEnabled.checked,
				listen_addr: dnsListen.value.trim(),
				protocol: dnsProto.value || 'both',
				upstreams: splitLines(dnsUpstreams.value),
				allow_sources: splitLines(dnsAllow.value),
				min_ttl_sec: parseInt(dnsMinTTL.value, 10) || 30,
				max_ttl_sec: parseInt(dnsMaxTTL.value, 10) || 3600
			});

			out.relays = collectRelaysEditor(out.relays || []);
			out.peers = collectPeers(out.peers || []);

			out.gateway_budget = Object.assign({}, out.gateway_budget || {}, {
				metering_mode: budMode.value || 'per_direction',
				rx_cap_bps: parseInt(budRx.value, 10) || 0,
				tx_cap_bps: parseInt(budTx.value, 10) || 0,
				combined_bps: parseInt(budComb.value, 10) || 0,
				reserved_bps: parseInt(budRes.value, 10) || 0
			});
			out.recovery = Object.assign({}, out.recovery || {}, {
				max_attempts: parseInt(recAtt.value, 10) || 0,
				deadline_ms: parseInt(recDl.value, 10) || 150
			});
			return out;
		};

		const loadRuntime = () => {
			if (!selected || !selected.connected) return Promise.resolve();
			const gw = selected.id;
			const rl = selected.relay_name || '';
			return Promise.all([
				callGwFlows(gw, rl, 100).catch((e) => ({ error: String(e) })),
				callGwRules(gw, rl).catch((e) => ({ error: String(e) })),
				callGwRelays(gw, rl).catch((e) => ({ error: String(e) }))
			]).then(([fResp, rResp, rlResp]) => {
				gwFlowsBody.innerHTML = '';
				if (!fResp || fResp.error) {
					gwFlowsBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 8 }, [(fResp && fResp.error) || _('Unavailable')])));
				} else {
					const list = fResp.flows || [];
					if (!list.length) {
						gwFlowsBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 8 }, [_('No active server flows.')])));
					} else {
						list.forEach((f) => {
							const devLabel = (f.device_name || f.device_id || '-') + ((f.device_tags && f.device_tags.length) ? (' [' + f.device_tags.join(', ') + ']') : '');
							const dstTxt = fmtAddrPort(f.dst, f.dst_port) + (f.domain_hint ? (' (' + f.domain_hint + ')') : '');
							const closeBtn = E('button', {
								class: 'btn cbi-button cbi-button-remove',
								click: () => callGwFlowClose(gw, rl, f.id, '', '').then((res) => {
									if (res && res.error) {
										ui.addNotification(null, E('p', {}, [_('Close flow failed: ') + res.error]), 'warning');
										return;
									}
									ui.addNotification(null, E('p', {}, [_('Closed server flow #') + String(f.id)]));
									loadRuntime();
								})
							}, [_('Close')]);
							gwFlowsBody.appendChild(E('tr', { class: 'tr' }, [
								E('td', { class: 'td' }, [String(f.id)]),
								E('td', { class: 'td' }, [devLabel]),
								E('td', { class: 'td' }, [fmtAddrPort(f.src, f.src_port) + ' -> ' + dstTxt]),
								E('td', { class: 'td' }, [f.policy_name || 'default']),
								E('td', { class: 'td' }, [f.matched_rule || f.rule_id || '-']),
								E('td', { class: 'td' }, [f.exit_display || ('#' + String(f.egress_id || 0))]),
								E('td', { class: 'td' }, [String(f.rx_bytes || 0) + ' / ' + String(f.tx_bytes || 0)]),
								E('td', { class: 'td' }, closeBtn)
							]));
						});
					}
				}

				gwRulesBody.innerHTML = '';
				if (!rResp || rResp.error) {
					gwRulesBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 4 }, [(rResp && rResp.error) || _('Unavailable')])));
				} else {
					const rules = rResp.rules || [];
					if (!rules.length) {
						gwRulesBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 4 }, [_('No Mihomo rules loaded on server.')])));
					} else {
						rules.forEach((r) => {
							gwRulesBody.appendChild(E('tr', { class: 'tr' }, [
								E('td', { class: 'td' }, [r.policy || 'default']),
								E('td', { class: 'td' }, [r.id || '-']),
								E('td', { class: 'td' }, [r.action || '-']),
								E('td', { class: 'td' }, [String(r.hits || 0)])
							]));
						});
					}
				}

				gwRelaysBody.innerHTML = '';
				if (!rlResp || rlResp.error) {
					gwRelaysBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 6 }, [(rlResp && rlResp.error) || _('Unavailable')])));
				} else {
					const rls = rlResp.relays || [];
					if (!rls.length) {
						gwRelaysBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 6 }, [_('No outbound next-hop relays configured.')])));
					} else {
						rls.forEach((item) => {
							gwRelaysBody.appendChild(E('tr', { class: 'tr' }, [
								E('td', { class: 'td' }, [item.name || '-']),
								E('td', { class: 'td' }, [item.display_name || item.name || '-']),
								E('td', { class: 'td' }, [item.connected ? _('Connected') : _('Offline')]),
								E('td', { class: 'td' }, [String(item.active_paths || 0)]),
								E('td', { class: 'td' }, [String(item.active_flows || 0)]),
								E('td', { class: 'td' }, [item.on_failure || 'reject'])
							]));
						});
					}
				}
			});
		};

		const loadSelectedConfig = () => {
			if (!selected) return Promise.resolve();
			return callGwConfig(selected.id, selected.relay_name || '').then((resp) => {
				if (!resp || resp.error || !resp.config) {
					setFeedback(_('Failed to load server config: ') + ((resp && resp.error) || _('offline')), 'err');
					return;
				}
				remoteMeta = resp;
				remoteCfg = resp.config;
				renderBanner();
				populateForms(remoteCfg, resp.effective_rules_yaml || '');
				setFeedback(_('Loaded server configuration v') + String(remoteCfg.version || 1), 'ok');
				return loadRuntime();
			}).catch((err) => {
				setFeedback(_('Failed to load server config: ') + String(err), 'err');
			});
		};

		const refreshList = () => callGateways().then((resp) => {
			targets = (resp && resp.targets) || [];
			populateSelect();
			if (selected && selected.connected) return loadSelectedConfig();
		}).catch((err) => {
			setFeedback(_('Failed to discover remote Gateways: ') + String(err), 'err');
		});

		targetSelect.addEventListener('change', () => {
			const idx = parseInt(targetSelect.value, 10);
			selected = targets[idx] || null;
			remoteCfg = null;
			remoteMeta = null;
			renderBanner();
			if (selected && selected.connected) loadSelectedConfig();
		});

		const getCandidatePayload = () => {
			if (jsonDetails.open) {
				return JSON.parse(jsonArea.value);
			}
			const c = buildCandidate();
			if (c) jsonArea.value = JSON.stringify(c, null, 2);
			return c;
		};

		const validateBtn = E('button', {
			class: 'btn cbi-button',
			click: () => {
				if (!selected) return;
				let cand;
				try {
					cand = getCandidatePayload();
					if (!cand) throw new Error(_('Load server config first'));
				} catch (e) {
					setFeedback(_('Invalid configuration: ') + String(e), 'err');
					return;
				}
				return callGwValidate(selected.id, selected.relay_name || '', cand, null).then((res) => {
					if (!res || res.error) {
						setFeedback(_('Server validation failed: ') + ((res && res.error) || _('unknown error')), 'err');
						return;
					}
					const diff = res.diff || {};
					let msg = (res.valid ? _('Validation passed') : _('Validation failed')) +
						' | changed=' + ((diff.changed_domains || []).join(',') || 'none') +
						' | session_restart=' + String(Boolean(diff.requires_session_restart)) +
						' | daemon_restart=' + String(Boolean(diff.requires_daemon_restart));
					if (res.self_lockout_risk) msg += ' | ' + _('Self-lockout warning: ') + res.self_lockout_reason;
					setFeedback(msg, (res.valid && !res.self_lockout_risk) ? 'ok' : 'err');
				});
			}
		}, [_('Validate Changes')]);

		const applyBtn = E('button', {
			class: 'btn cbi-button cbi-button-apply',
			click: () => {
				if (!selected) return;
				let cand;
				try {
					cand = getCandidatePayload();
					if (!cand) throw new Error(_('Load server config first'));
				} catch (e) {
					setFeedback(_('Invalid configuration: ') + String(e), 'err');
					return;
				}
				return callGwApply(selected.id, selected.relay_name || '', cand, null, Boolean(persistChk.checked), false).then((res) => {
					if (!res || res.error) {
						setFeedback(_('Apply to server failed: ') + ((res && res.error) || _('unknown error')), 'err');
						return;
					}
					let msg = _('Applied to server (v') + String(res.version || '') + ')';
					if (res.persisted) msg += ' | ' + _('Saved to ') + (res.config_path || 'disk');
					else if (res.persist_warning) msg += ' | ' + res.persist_warning;
					setFeedback(msg, 'ok');
					ui.addNotification(null, E('p', {}, [msg]));
					return loadSelectedConfig();
				});
			}
		}, [_('Apply & Save to Server')]);

		jsonDetails.appendChild(E('summary', { style: 'cursor:pointer;font-weight:bold;' }, [_('Advanced: Full Server JSON Configuration')]));
		jsonDetails.appendChild(E('div', { style: 'margin:8px 0;display:flex;gap:8px;' }, [
			E('button', {
				class: 'btn cbi-button',
				click: () => {
					const c = buildCandidate();
					if (c) {
						remoteCfg = c;
						jsonArea.value = JSON.stringify(c, null, 2);
						setFeedback(_('Synced form changes to JSON editor.'), 'ok');
					}
				}
			}, [_('Sync Forms to JSON')]),
			E('button', {
				class: 'btn cbi-button',
				click: () => {
					try {
						const parsed = JSON.parse(jsonArea.value);
						remoteCfg = parsed;
						populateForms(remoteCfg, '');
						setFeedback(_('Reloaded forms from JSON editor.'), 'ok');
					} catch (e) {
						setFeedback(_('JSON parse error: ') + String(e), 'err');
					}
				}
			}, [_('Load Forms from JSON')])
		]));
		jsonDetails.appendChild(jsonArea);

		populateSelect();
		if (selected && selected.connected) {
			loadSelectedConfig();
		}

		return E('div', { class: 'cbi-map' }, [
			E('h2', {}, [_('Remote Gateway Management & Routing')]),
			E('div', { class: 'cbi-map-descr' }, [
				_('Manage connected Gateways (and authorized next-hop relays) directly from Edge over the encrypted Nexora tunnel: edit server Mihomo routing rules, tag-to-sub-rule bindings, server DNS, next-hop relays, peer permissions, and bandwidth budgets.')
			]),

			// Target bar
			E('div', { class: 'cbi-section' }, [
				E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' }, [
					E('strong', {}, [_('Target Server:')]),
					targetSelect,
					E('button', { class: 'btn cbi-button', click: refreshList }, [_('Refresh List')]),
					E('button', { class: 'btn cbi-button', click: loadSelectedConfig }, [_('Reload Config')]),
					E('button', {
						class: 'btn cbi-button',
						click: () => {
							if (!selected) return;
							return callGwRekey(selected.id, selected.relay_name || '').then((res) => {
								if (res && res.error) setFeedback(_('Server rekey failed: ') + res.error, 'err');
								else setFeedback(_('Server key rotation initiated.'), 'ok');
							});
						}
					}, [_('Rotate Server Key')]),
					E('label', { style: 'margin-left:auto;display:inline-flex;align-items:center;gap:6px;' }, [
						persistChk,
						_('Persist to Server Disk')
					]),
					validateBtn,
					applyBtn
				]),
				statusBanner,
				feedbackBox
			]),

			// Section 1: Server Mihomo Routing Rules
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, [_('Server Routing Rules (Mihomo Sub-Rules)')]),
				fieldRow(_('Enable Server Mihomo Policy Engine'), mhEnabled),
				fieldRow(_('Default Direct Exit Label'), mhDirectLabel, _('Human-readable label shown for DIRECT traffic exiting this server (e.g. Main Server Direct).')),
				fieldRow(_('Unmatched Fallback Action'), mhUnmatched, _('Keep Reject so explicit policy targets never silently leak to DIRECT.')),
				fieldRow(_('GeoIP MMDB Path (optional)'), mhGeoMMDB),
				fieldRow(_('GeoIP.dat Path (optional)'), mhGeoIPDat),
				fieldRow(_('GeoSite.dat Path (optional)'), mhGeoSiteDat),

				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin:12px 0 6px;' }, [
					E('strong', {}, [_('Device Tag to Sub-Rule Policy Bindings')]),
					E('button', {
						class: 'btn cbi-button cbi-button-add',
						click: () => {
							const cur = collectTagBindings();
							cur.push({ id: 'bind-' + (cur.length + 1), priority: (cur.length + 1) * 10, require_tags: [], policy: 'default' });
							renderTagBindings(cur);
						}
					}, [_('Add Binding')])
				]),
				E('table', { class: 'table' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Binding ID')),
						E('th', { class: 'th' }, _('Priority')),
						E('th', { class: 'th' }, _('Origin Edges')),
						E('th', { class: 'th' }, _('Require Tags')),
						E('th', { class: 'th' }, _('Any Tags')),
						E('th', { class: 'th' }, _('Exclude Tags')),
						E('th', { class: 'th' }, _('Policy Sub-Rule')),
						E('th', { class: 'th' }, _('Action'))
					])),
					bindingsBody
				]),

				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin:12px 0 6px;' }, [
					E('strong', {}, [_('Mihomo Rules YAML (rules / sub-rules / rule-providers)')]),
					E('button', {
						class: 'btn cbi-button',
						click: () => {
							mhEnabled.checked = true;
							mhYaml.value = SAMPLE_YAML;
							if (!collectTagBindings().length) {
								renderTagBindings([
									{ id: 'hk-only-devices', priority: 10, require_tags: ['hk-only'], policy: 'hk-only' },
									{ id: 'smart-route-devices', priority: 20, require_tags: ['smart-route'], policy: 'cn-direct-hk' }
								]);
							}
						}
					}, [_('Insert Sample Template')])
				]),
				mhRulesNote,
				mhYaml
			]),

			// Section 2: Server DNS
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, [_('Server Plain UDP / TCP DNS Forwarder')]),
				fieldRow(_('Enable Server DNS'), dnsEnabled),
				fieldRow(_('Server DNS Listen Address'), dnsListen),
				fieldRow(_('DNS Listen Protocol'), dnsProto),
				fieldRow(_('DNS Upstreams (one per line, udp:// or tcp://)'), dnsUpstreams),
				fieldRow(_('Extra Allowed Source CIDRs (one per line, optional)'), dnsAllow),
				fieldRow(_('Min Cache TTL (sec)'), dnsMinTTL),
				fieldRow(_('Max Cache TTL (sec)'), dnsMaxTTL)
			]),

			// Section 3: Server Next-Hop Relays
			E('div', { class: 'cbi-section' }, [
				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;' }, [
					E('h3', { style: 'margin:0;' }, [_('Server Next-Hop Relays (relays[])')]),
					E('button', {
						class: 'btn cbi-button cbi-button-add',
						click: () => {
							const cur = collectRelaysEditor((remoteCfg && remoteCfg.relays) || []);
							cur.push({
								name: 'HK-NEXT',
								display_name: 'HK Exit (HK-NEXT)',
								enabled: true,
								egress_id: 1,
								egress_epoch: 1,
								on_failure: 'reject',
								gateway: { id: 'gw-hk', name: 'HK', bootstrap_addr: '', udp_endpoints: [], addr_family: 4, allow_tcp_fallback: true, enabled: true },
								identity: { key_ref: 'main-to-hk', edge_id: '', gateway_id: '', handle: '', psk: '', network_domain: 1, allowed_egresses: [1], allowed_prefixes: ['192.168.1.0/24'] }
							});
							if (remoteCfg) remoteCfg.relays = cur;
							renderRelaysEditor(cur);
						}
					}, [_('Add Next-Hop Relay')])
				]),
				relaysWrap
			]),

			// Section 4: Server Peer Permissions & Bandwidth Budget
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, [_('Server Peer Tag Permissions & Bandwidth Budget')]),
				E('table', { class: 'table', style: 'margin-bottom:14px;' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Peer KeyRef')),
						E('th', { class: 'th' }, _('Edge ID')),
						E('th', { class: 'th' }, _('Allowed Tags')),
						E('th', { class: 'th' }, _('Default Tags')),
						E('th', { class: 'th' }, _('Allowed Relays')),
						E('th', { class: 'th' }, _('Require Context')),
						E('th', { class: 'th' }, _('Allow Remote Mgmt'))
					])),
					peersBody
				]),
				fieldRow(_('Gateway Metering Mode'), budMode),
				fieldRow(_('RX Cap (bps)'), budRx),
				fieldRow(_('TX Cap (bps)'), budTx),
				fieldRow(_('Combined RX+TX Cap (bps)'), budComb),
				fieldRow(_('Reserved Control Bandwidth (bps)'), budRes),
				fieldRow(_('Finite ARQ Max Attempts'), recAtt),
				fieldRow(_('ARQ Deadline (ms)'), recDl),
				jsonDetails
			]),

			// Section 5: Live Server Runtime
			E('div', { class: 'cbi-section' }, [
				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;' }, [
					E('h3', { style: 'margin:0;' }, [_('Live Server Flows, Rule Hits & Relays')]),
					E('button', { class: 'btn cbi-button', click: loadRuntime }, [_('Refresh Runtime')])
				]),
				E('h4', {}, [_('Server Active Flows')]),
				E('table', { class: 'table', style: 'margin-bottom:12px;' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Flow')),
						E('th', { class: 'th' }, _('Device / Tags')),
						E('th', { class: 'th' }, _('Source -> Dest')),
						E('th', { class: 'th' }, _('Policy')),
						E('th', { class: 'th' }, _('Matched Rule')),
						E('th', { class: 'th' }, _('Actual Exit')),
						E('th', { class: 'th' }, _('Rx / Tx Bytes')),
						E('th', { class: 'th' }, _('Action'))
					])),
					gwFlowsBody
				]),
				E('h4', {}, [_('Server Mihomo Rule Hit Counters')]),
				E('table', { class: 'table', style: 'margin-bottom:12px;' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Policy')),
						E('th', { class: 'th' }, _('Rule')),
						E('th', { class: 'th' }, _('Target')),
						E('th', { class: 'th' }, _('Hits'))
					])),
					gwRulesBody
				]),
				E('h4', {}, [_('Server Outbound Relays Status')]),
				E('table', { class: 'table' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Target')),
						E('th', { class: 'th' }, _('Display Name')),
						E('th', { class: 'th' }, _('Status')),
						E('th', { class: 'th' }, _('Active Paths')),
						E('th', { class: 'th' }, _('Active Flows')),
						E('th', { class: 'th' }, _('Failure Policy'))
					])),
					gwRelaysBody
				])
			])
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
