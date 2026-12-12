'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

const PATH_COLORS = ['#1f6feb', '#2da44e', '#d97706', '#8250df', '#0e7490', '#cf222e'];

const callStatus = rpc.declare({ object: 'luci.nexora', method: 'status', expect: {} });
const callHistory = rpc.declare({ object: 'luci.nexora', method: 'history', expect: {} });
const callDrain = rpc.declare({ object: 'luci.nexora', method: 'drain', params: ['path_id', 'session_tag'], expect: {} });
const callRekey = rpc.declare({ object: 'luci.nexora', method: 'rekey', expect: {} });

function num(v) {
	const n = Number(v);
	return Number.isFinite(n) ? n : 0;
}

function fmtBps(v) {
	const x = num(v);
	if (x <= 0) return '0.0 Kbps';
	if (x >= 1e9) return (x / 1e9).toFixed(2) + ' Gbps';
	if (x >= 1e6) return (x / 1e6).toFixed(2) + ' Mbps';
	return (x / 1e3).toFixed(1) + ' Kbps';
}

function fmtBytes(b) {
	const x = num(b);
	if (x <= 0) return '0 B';
	if (x >= 1073741824) return (x / 1073741824).toFixed(2) + ' GiB';
	if (x >= 1048576) return (x / 1048576).toFixed(2) + ' MiB';
	if (x >= 1024) return (x / 1024).toFixed(1) + ' KiB';
	return Math.round(x) + ' B';
}

function drawSeriesCanvas(canvas, seriesList, yLabelFn) {
	if (!canvas) return;
	const rect = canvas.getBoundingClientRect();
	if (rect.width <= 0 || rect.height <= 0) return;
	const dpr = window.devicePixelRatio || 1;
	canvas.width = Math.round(rect.width * dpr);
	canvas.height = Math.round(rect.height * dpr);
	const ctx = canvas.getContext('2d');
	ctx.scale(dpr, dpr);

	const W = rect.width;
	const H = rect.height;
	const pad = { l: 54, r: 10, t: 10, b: 18 };
	const pw = W - pad.l - pad.r;
	const ph = H - pad.t - pad.b;

	ctx.clearRect(0, 0, W, H);
	let maxVal = 0, maxLen = 0;
	seriesList.forEach((s) => {
		if (s.values.length > maxLen) maxLen = s.values.length;
		s.values.forEach((v) => { if (v > maxVal) maxVal = v; });
	});
	maxVal = (maxVal > 0 ? maxVal : 1) * 1.12;

	ctx.strokeStyle = 'rgba(128,128,128,0.22)';
	ctx.fillStyle = '#6b7280';
	ctx.font = '11px monospace';
	ctx.textAlign = 'right';
	ctx.textBaseline = 'middle';
	for (let i = 0; i <= 4; i++) {
		const y = pad.t + ph - (ph * i) / 4;
		ctx.beginPath();
		ctx.moveTo(pad.l, y);
		ctx.lineTo(W - pad.r, y);
		ctx.stroke();
		ctx.fillText(yLabelFn((maxVal * i) / 4), pad.l - 5, y);
	}

	if (maxLen < 2) {
		ctx.textAlign = 'center';
		ctx.fillText(_('Waiting for samples...'), pad.l + pw / 2, pad.t + ph / 2);
		return;
	}

	seriesList.forEach((s) => {
		if (s.values.length < 2) return;
		ctx.strokeStyle = s.color;
		ctx.lineWidth = s.dashed ? 1.2 : 1.8;
		ctx.setLineDash(s.dashed ? [4, 3] : []);
		ctx.beginPath();
		s.values.forEach((v, idx) => {
			const x = pad.l + (pw * idx) / (maxLen - 1);
			const y = pad.t + ph - (Math.min(num(v), maxVal) / maxVal) * ph;
			if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
		});
		ctx.stroke();
	});
	ctx.setLineDash([]);
}

return view.extend({
	load: function() {
		return Promise.all([
			callStatus().catch((err) => ({ error: String(err) })),
			callHistory().catch(() => ({ points: [] }))
		]);
	},

	render: function(data) {
		const st0 = data[0] || {};
		const hist0 = (data[1] && data[1].points) || [];

		const kpiGrid = E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin-bottom:14px;' });
		const tpCanvas = E('canvas', { style: 'width:100%;height:210px;display:block;' });
		const rttCanvas = E('canvas', { style: 'width:100%;height:210px;display:block;' });
		const weightBox = E('div', { style: 'display:flex;flex-direction:column;gap:8px;' });
		const pathBody = E('tbody', {});
		const sessBody = E('tbody', {});

		const clearTables = (msg) => {
			weightBox.innerHTML = '';
			weightBox.appendChild(E('div', { style: 'opacity:0.7;' }, [msg]));
			pathBody.innerHTML = '';
			pathBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 10 }, [msg])));
			sessBody.innerHTML = '';
			sessBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 6 }, [msg])));
			drawSeriesCanvas(tpCanvas, [], (v) => v.toFixed(0));
			drawSeriesCanvas(rttCanvas, [], (v) => v.toFixed(0));
		};

		const update = (st, points) => {
			if (!st || st.error) {
				const errText = (st && st.error) || _('unreachable');
				kpiGrid.innerHTML = '';
				kpiGrid.appendChild(E('div', { class: 'alert-message warning' }, [_('Nexora daemon is not running or unreachable: ') + errText]));
				clearTables(_('Daemon offline.'));
				return;
			}
			const latest = points.length ? points[points.length - 1] : {};
			const paths = st.paths || [];
			const activePaths = paths.filter((p) => p.state === 'ACTIVE').length;
			const sessions = st.sessions || [];
			const flows = sessions.reduce((a, s) => a + num(s.active_flows), 0);

			const card = (label, val, sub) => E('div', {
				style: 'border:1px solid rgba(128,128,128,0.25);border-radius:4px;padding:10px 12px;'
			}, [
				E('div', { style: 'font-size:12px;opacity:0.75;margin-bottom:4px;' }, [label]),
				E('div', { style: 'font-size:17px;font-weight:600;font-family:monospace;' }, [val]),
				E('div', { style: 'font-size:11px;opacity:0.7;margin-top:3px;font-family:monospace;' }, [sub])
			]);

			kpiGrid.innerHTML = '';
			kpiGrid.appendChild(card(_('Effective Down / Up'),
				fmtBps(latest.user_delivered_down_bps) + ' / ' + fmtBps(latest.user_delivered_up_bps),
				_('Wire: ') + fmtBps(latest.outer_wire_down_bps) + ' / ' + fmtBps(latest.outer_wire_up_bps)));
			kpiGrid.appendChild(card(_('Active Paths / Sessions'),
				activePaths + '/' + paths.length + ' · ' + sessions.length,
				paths.some((p) => p.carrier_degraded) ? _('Carrier: includes TCP fallback') : _('Carrier: native UDP')));
			kpiGrid.appendChild(card(_('Active Flows'),
				String(flows),
				_('Reorder avg: ') + num(st.reorder && st.reorder.avg_wait_ms).toFixed(1) + ' ms'));
			kpiGrid.appendChild(card(_('Repair / Drops'),
				fmtBytes(st.counters && st.counters.repair_bytes),
				_('Reasm: ') + num(st.counters && st.counters.reassembly_drop) + ' | ' + _('Queue: ') + num(st.counters && st.counters.queue_drop)));
			kpiGrid.appendChild(card(_('Memory'),
				fmtBytes(st.memory_alloc_bytes),
				_('Warn limit: ') + fmtBytes(st.memory_warn_bytes)));
			const dnsSt = st.dns || {};
			const sniSt = st.sni || {};
			const dnsProto = dnsSt.protocol ? ('(' + dnsSt.protocol + ')') : '';
			kpiGrid.appendChild(card(_('Split DNS / SNI'),
				(dnsSt.enabled ? ('DNS' + dnsProto + ' ' + num(dnsSt.queries_total)) : _('DNS off')) + ' · ' +
				(sniSt.enabled ? ('SNI(' + (sniSt.mode || 'obs') + ') ' + num(sniSt.matched_sni)) : _('SNI off')),
				'UDP/TCP: ' + num(dnsSt.udp_queries) + '/' + num(dnsSt.tcp_queries) + ' | ' +
				_('Direct: ') + num(dnsSt.direct_queries) + ' | ' + _('Egress: ') + num(dnsSt.egress_queries) +
				' | AAAA: ' + num(dnsSt.aaaa_filtered) + ' | QUIC: ' + num(sniSt.quic_observed)));

			drawSeriesCanvas(tpCanvas, [
				{ color: '#1f6feb', values: points.map((p) => num(p.user_delivered_down_bps)) },
				{ color: '#2da44e', values: points.map((p) => num(p.user_delivered_up_bps)) },
				{ color: '#8b949e', dashed: true, values: points.map((p) => num(p.outer_wire_up_bps) + num(p.outer_wire_down_bps)) },
				{ color: '#d97706', values: points.map((p) => num(p.repair_bps)) }
			], (v) => (v >= 1e6 ? (v / 1e6).toFixed(1) + 'M' : (v / 1e3).toFixed(0) + 'K'));

			const idSet = {};
			points.forEach((p) => Object.keys(p.path_rtt_ms || {}).forEach((k) => { idSet[k] = true; }));
			const ids = Object.keys(idSet).sort((a, b) => Number(a) - Number(b));
			drawSeriesCanvas(rttCanvas, ids.map((id, idx) => ({
				color: PATH_COLORS[idx % PATH_COLORS.length],
				values: points.map((p) => num(p.path_rtt_ms && p.path_rtt_ms[id]))
			})), (v) => num(v).toFixed(0) + 'ms');

			weightBox.innerHTML = '';
			if (!paths.length) {
				weightBox.appendChild(E('div', { style: 'opacity:0.7;' }, [_('No active paths.')]));
			} else {
				paths.forEach((p, idx) => {
					const pct = Math.max(0, Math.min(100, num(p.weight_pct)));
					weightBox.appendChild(E('div', { style: 'display:grid;grid-template-columns:160px 1fr 190px;gap:10px;align-items:center;font-family:monospace;font-size:12px;' }, [
						E('div', {}, ['P' + p.path_id + ' (' + (p.wan_name || 'wan') + ') [' + (p.state || '-') + ']']),
						E('div', { style: 'height:10px;background:rgba(128,128,128,0.2);border-radius:3px;overflow:hidden;' },
							E('div', { style: 'height:100%;width:' + pct.toFixed(1) + '%;background:' + PATH_COLORS[idx % PATH_COLORS.length] + ';' })),
						E('div', {}, [pct.toFixed(1) + '% · ' + num(p.srtt_ms).toFixed(1) + 'ms · ' + fmtBytes(p.inflight_bytes) + '/' + fmtBytes(p.cwnd_bytes)])
					]));
				});
			}

			pathBody.innerHTML = '';
			if (!paths.length) {
				pathBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 10 }, [_('No active paths.')])));
			} else {
				paths.forEach((p) => {
					const drainBtn = E('button', {
						class: 'btn cbi-button cbi-button-action',
						click: () => callDrain(p.path_id, p.session_tag || '').then((res) => {
							if (res && res.error) {
								ui.addNotification(null, E('p', {}, [_('Path drain failed: ') + res.error]), 'warning');
								return;
							}
							ui.addNotification(null, E('p', {}, [_('Path draining requested: P') + p.path_id]));
						}).catch((err) => {
							ui.addNotification(null, E('p', {}, [_('Path drain failed: ') + String(err)]), 'warning');
						})
					}, [_('Drain')]);
					pathBody.appendChild(E('tr', { class: 'tr' }, [
						E('td', { class: 'td' }, ['P' + p.path_id + ' (e' + p.path_epoch + ')']),
						E('td', { class: 'td' }, [p.wan_name || ('#' + p.wan_id)]),
						E('td', { class: 'td' }, [p.state || '-']),
						E('td', { class: 'td' }, [p.carrier || '-']),
						E('td', { class: 'td' }, [String(num(p.effective_outer_mtu)) + ' B']),
						E('td', { class: 'td' }, [num(p.srtt_ms).toFixed(1) + ' / ' + num(p.rtt_var_ms).toFixed(1) + ' ms']),
						E('td', { class: 'td' }, [(num(p.loss_rate) * 100).toFixed(2) + '%']),
						E('td', { class: 'td' }, [fmtBytes(p.inflight_bytes) + ' / ' + fmtBytes(p.cwnd_bytes)]),
						E('td', { class: 'td' }, [fmtBps(p.pacing_rate_bps)]),
						E('td', { class: 'td' }, drainBtn)
					]));
				});
			}

			sessBody.innerHTML = '';
			if (!sessions.length) {
				sessBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 6 }, [_('No active sessions.')])));
			} else {
				sessions.forEach((s) => {
					sessBody.appendChild(E('tr', { class: 'tr' }, [
						E('td', { class: 'td' }, [s.session_tag || '-']),
						E('td', { class: 'td' }, [String(num(s.session_epoch))]),
						E('td', { class: 'td' }, [s.state || '-']),
						E('td', { class: 'td' }, [String(num(s.key_epoch))]),
						E('td', { class: 'td' }, [s.key_ref || '-']),
						E('td', { class: 'td' }, [num(s.active_flows) + ' / ' + num(s.max_flows)])
					]));
				});
			}
		};

		poll.add(() => Promise.all([
			callStatus().catch((err) => ({ error: String(err) })),
			callHistory().catch(() => ({ points: [] }))
		]).then(([s, h]) => update(s || {}, (h && h.points) || [])), 2);
		setTimeout(() => update(st0, hist0), 50);

		const rekeyBtn = E('button', {
			class: 'btn cbi-button cbi-button-apply',
			click: () => callRekey().then((res) => {
				if (res && res.error) {
					ui.addNotification(null, E('p', {}, [_('Key rotation failed: ') + res.error]), 'warning');
					return;
				}
				ui.addNotification(null, E('p', {}, [_('UDP key update initiated.')]));
			}).catch((err) => {
				ui.addNotification(null, E('p', {}, [_('Key rotation failed: ') + String(err)]), 'warning');
			})
		}, [_('Rotate Session Keys')]);

		return E('div', { class: 'cbi-map' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;' }, [
				E('h2', { style: 'margin:0;' }, _('Nexora Multi-Path Aggregation')),
				rekeyBtn
			]),
			kpiGrid,
			E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:14px;margin-bottom:14px;' }, [
				E('div', { class: 'cbi-section', style: 'padding:12px;' }, [
					E('h3', { style: 'margin-top:0;' }, _('Throughput Trend (120s) — Down / Up / Wire / Repair')),
					tpCanvas
				]),
				E('div', { class: 'cbi-section', style: 'padding:12px;' }, [
					E('h3', { style: 'margin-top:0;' }, _('Per-Path SRTT (ms)')),
					rttCanvas
				])
			]),
			E('div', { class: 'cbi-section', style: 'padding:12px;margin-bottom:14px;' }, [
				E('h3', { style: 'margin-top:0;' }, _('Path Weight & Congestion Window')),
				weightBox
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, _('Active Paths')),
				E('table', { class: 'table' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Path')),
						E('th', { class: 'th' }, _('WAN')),
						E('th', { class: 'th' }, _('State')),
						E('th', { class: 'th' }, _('Carrier')),
						E('th', { class: 'th' }, _('Outer MTU')),
						E('th', { class: 'th' }, _('SRTT / Var')),
						E('th', { class: 'th' }, _('Loss')),
						E('th', { class: 'th' }, _('In-Flight / Cwnd')),
						E('th', { class: 'th' }, _('Pacing')),
						E('th', { class: 'th' }, _('Action'))
					])),
					pathBody
				])
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, _('Sessions')),
				E('table', { class: 'table' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Session Tag')),
						E('th', { class: 'th' }, _('Epoch')),
						E('th', { class: 'th' }, _('State')),
						E('th', { class: 'th' }, _('Key Epoch')),
						E('th', { class: 'th' }, _('Key Ref')),
						E('th', { class: 'th' }, _('Flows'))
					])),
					sessBody
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
