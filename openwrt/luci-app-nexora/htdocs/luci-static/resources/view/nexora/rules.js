'use strict';
'require view';
'require form';
'require rpc';
'require poll';
'require ui';

const callFlows = rpc.declare({ object: 'luci.nexora', method: 'flows', params: ['limit'], expect: {} });
const callRules = rpc.declare({ object: 'luci.nexora', method: 'rules', expect: {} });
const callDevices = rpc.declare({ object: 'luci.nexora', method: 'devices', expect: {} });
const callCloseFlow = rpc.declare({ object: 'luci.nexora', method: 'flow_close', params: ['flow_id', 'origin_edge_id', 'device_id'], expect: {} });

function fmtAddrPort(ip, port) {
	const host = ip || '-';
	const p = port || 0;
	return host.indexOf(':') !== -1 ? '[' + host + ']:' + p : host + ':' + p;
}

return view.extend({
	load: function() {
		return Promise.all([
			callFlows(100).catch((err) => ({ error: String(err) })),
			callRules().catch((err) => ({ error: String(err) })),
			callDevices().catch((err) => ({ error: String(err) }))
		]);
	},

	render: function(data) {
		const m = new form.Map('nexora', _('Egress Routing Rules & Active Flows'),
			_('New connections are evaluated in priority order and pinned to one Egress for their lifetime. Rule reloads affect new connections only.'));

		const g = m.section(form.NamedSection, 'main', 'globals', _('Default Policy'));
		let o = g.option(form.ListValue, 'default_action', _('Default Action'));
		o.value('egress', _('Aggregate via Egress'));
		o.value('direct', _('Local Direct'));
		o.value('block', _('Block'));
		g.option(form.Value, 'default_egress', _('Default Egress ID')).datatype = 'uinteger';
		g.option(form.Value, 'default_group', _('Default Egress Group'));
		o = g.option(form.Flag, 'default_fail_closed', _('Fail-Closed when Default Egress Unhealthy'));
		o.rmempty = false;

		const r = m.section(form.GridSection, 'rule', _('Custom Policy Rules'));
		r.addremove = true;
		r.anonymous = false;

		r.option(form.Value, 'id', _('Rule ID'));
		o = r.option(form.ListValue, 'tier', _('Priority Tier'));
		o.value('2', _('2: Block'));
		o.value('3', _('3: Device / CIDR'));
		o.value('4', _('4: Domain'));
		o.value('5', _('5: Proto / Port'));
		r.option(form.Value, 'priority', _('Order')).datatype = 'uinteger';
		o = r.option(form.DynamicList, 'src_prefix', _('Source Prefixes'));
		o.modalonly = true;
		o = r.option(form.DynamicList, 'dst_prefix', _('Destination Prefixes'));
		o.modalonly = true;
		o = r.option(form.DynamicList, 'domain', _('Destination Domains'));
		o.modalonly = true;
		o = r.option(form.DynamicList, 'sni', _('TLS / QUIC SNI Hostnames'));
		o.modalonly = true;
		o = r.option(form.Value, 'proto', _('IP Protocol (6=TCP, 17=UDP)'));
		o.datatype = 'range(0,255)';
		o.modalonly = true;
		o = r.option(form.Value, 'dst_port_min', _('Dest Port Min'));
		o.datatype = 'port';
		o.modalonly = true;
		o = r.option(form.Value, 'dst_port_max', _('Dest Port Max'));
		o.datatype = 'port';
		o.modalonly = true;
		o = r.option(form.ListValue, 'action', _('Action'));
		o.value('egress', _('Egress'));
		o.value('direct', _('Direct'));
		o.value('block', _('Block'));
		r.option(form.Value, 'egress_id', _('Egress ID')).datatype = 'uinteger';
		o = r.option(form.Value, 'egress_group', _('Egress Group'));
		o.modalonly = true;
		o = r.option(form.Value, 'direct_wan_id', _('Direct WAN ID (optional, action=direct)'));
		o.datatype = 'uinteger';
		o.depends('action', 'direct');
		o.modalonly = true;
		o = r.option(form.ListValue, 'class', _('Traffic Class'));
		o.value('', _('Auto'));
		o.value('control', 'CONTROL');
		o.value('realtime', 'REALTIME');
		o.value('interactive', 'INTERACTIVE');
		o.value('streaming', 'STREAMING');
		o.value('bulk', 'BULK');
		o.value('background', 'BACKGROUND');
		o = r.option(form.Value, 'reorder_budget_ms', _('Reorder Budget Override (ms)'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		o = r.option(form.Flag, 'fail_closed', _('Fail-Closed'));
		o.rmempty = false;

		const flowBody = E('tbody', {});
		const ruleBody = E('tbody', {});
		const devBody = E('tbody', {});

		const renderFlows = (resp) => {
			flowBody.innerHTML = '';
			if (!resp || resp.error) {
				flowBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 8 }, [_('Unavailable: ') + ((resp && resp.error) || _('offline'))])));
				return;
			}
			const list = resp.flows || [];
			if (!list.length) {
				flowBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 8 }, [_('No active flows.')])));
				return;
			}
			list.forEach((f) => {
				const devLabel = (f.device_name || f.device_id || '-') + ((f.device_tags && f.device_tags.length) ? (' [' + f.device_tags.join(', ') + ']') : '');
				const dstTxt = fmtAddrPort(f.dst, f.dst_port) + (f.domain_hint ? (' (' + f.domain_hint + ')') : '');
				const exitTxt = f.exit_display || ('#' + (f.egress_id || 0) + ' (e' + (f.egress_epoch || 0) + ')');
				const ruleTxt = (f.policy_name ? (f.policy_name + ' / ') : '') + (f.matched_rule || f.rule_id || '-');
				const closeBtn = E('button', {
					class: 'btn cbi-button cbi-button-remove',
					click: () => callCloseFlow(f.id, '', '').then((res) => {
						if (res && res.error) {
							ui.addNotification(null, E('p', {}, [_('Close flow failed: ') + res.error]), 'warning');
							return;
						}
						ui.addNotification(null, E('p', {}, [_('Flow closed: #') + f.id]));
					})
				}, [_('Close')]);
				flowBody.appendChild(E('tr', { class: 'tr' }, [
					E('td', { class: 'td' }, [String(f.id)]),
					E('td', { class: 'td' }, [devLabel]),
					E('td', { class: 'td' }, [fmtAddrPort(f.src, f.src_port) + ' -> ' + dstTxt]),
					E('td', { class: 'td' }, [exitTxt]),
					E('td', { class: 'td' }, [f.class || '-']),
					E('td', { class: 'td' }, [ruleTxt]),
					E('td', { class: 'td' }, [(f.rx_bytes || 0) + ' / ' + (f.tx_bytes || 0)]),
					E('td', { class: 'td' }, closeBtn)
				]));
			});
		};

		const renderDevices = (resp) => {
			devBody.innerHTML = '';
			if (!resp || resp.error) {
				devBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 5 }, [_('Unavailable: ') + ((resp && resp.error) || _('offline'))])));
				return;
			}
			const list = resp.devices || [];
			if (!list.length) {
				devBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 5 }, [_('No devices discovered yet.')])));
				return;
			}
			list.forEach((d) => {
				const ips = (d.observed_ips && d.observed_ips.length) ? d.observed_ips.join(', ') : ((d.bound_ips || []).join(', ') || '-');
				const mac = d.observed_mac || ((d.bound_macs || []).join(', ')) || '-';
				const cutBtn = d.device_id ? E('button', {
					class: 'btn cbi-button cbi-button-action',
					click: () => callCloseFlow(0, d.origin_edge_id || '', d.device_id).then((res) => {
						if (res && res.error) {
							ui.addNotification(null, E('p', {}, [_('Close flow failed: ') + res.error]), 'warning');
							return;
						}
						ui.addNotification(null, E('p', {}, [_('Closed active flows for device: ') + (d.name || d.device_id)]));
					})
				}, [_('Close Flows')]) : E('span', {}, ['-']);
				devBody.appendChild(E('tr', { class: 'tr' }, [
					E('td', { class: 'td' }, [d.origin_edge_id || '-']),
					E('td', { class: 'td' }, [(d.name || d.device_id || '-') + (d.device_id ? (' (' + d.device_id + ')') : '')]),
					E('td', { class: 'td' }, [(d.tags && d.tags.length) ? d.tags.join(', ') : '-']),
					E('td', { class: 'td' }, [ips + ' / ' + mac]),
					E('td', { class: 'td' }, cutBtn)
				]));
			});
		};

		const renderRules = (resp) => {
			ruleBody.innerHTML = '';
			if (!resp || resp.error) {
				ruleBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 8 }, [_('Unavailable: ') + ((resp && resp.error) || _('offline'))])));
				return;
			}
			const list = resp.rules || [];
			if (!list.length) {
				ruleBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 8 }, [_('No custom rules loaded.')])));
				return;
			}
			list.forEach((item) => {
				const target = item.action === 'direct'
					? (item.direct_wan_id ? ('WAN #' + item.direct_wan_id) : _('Local Direct'))
					: (item.egress_group || (item.egress_id ? ('#' + item.egress_id) : '-'));
				const hosts = [].concat(item.domains || [], item.snis || []);
				ruleBody.appendChild(E('tr', { class: 'tr' }, [
					E('td', { class: 'td' }, [item.id || '-']),
					E('td', { class: 'td' }, ['Tier ' + (item.tier || 0)]),
					E('td', { class: 'td' }, [String(item.priority || 0)]),
					E('td', { class: 'td' }, [item.action || '-']),
					E('td', { class: 'td' }, [target]),
					E('td', { class: 'td' }, [hosts.length ? hosts.join(', ') : '-']),
					E('td', { class: 'td' }, [item.class || 'auto']),
					E('td', { class: 'td' }, [String(item.hits || 0)])
				]));
			});
		};

		renderFlows(data[0]);
		renderRules(data[1]);
		renderDevices(data[2]);
		poll.add(() => Promise.all([
			callFlows(100).catch((err) => ({ error: String(err) })),
			callRules().catch((err) => ({ error: String(err) })),
			callDevices().catch((err) => ({ error: String(err) }))
		]).then(([fResp, rResp, dResp]) => {
			renderFlows(fResp);
			renderRules(rResp);
			renderDevices(dResp);
		}), 3);

		return m.render().then((formNode) => E('div', {}, [
			formNode,
			E('div', { class: 'cbi-section', style: 'margin-top:16px;' }, [
				E('h3', {}, _('Discovered Devices & Policy Tags')),
				E('table', { class: 'table' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Origin Edge')),
						E('th', { class: 'th' }, _('Device')),
						E('th', { class: 'th' }, _('Policy Tags')),
						E('th', { class: 'th' }, _('Observed IP / MAC')),
						E('th', { class: 'th' }, _('Action'))
					])),
					devBody
				])
			]),
			E('div', { class: 'cbi-section', style: 'margin-top:16px;' }, [
				E('h3', {}, _('Policy Rule Hit Counters')),
				E('table', { class: 'table' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Rule ID')),
						E('th', { class: 'th' }, _('Tier')),
						E('th', { class: 'th' }, _('Order')),
						E('th', { class: 'th' }, _('Action')),
						E('th', { class: 'th' }, _('Target Egress / Group / WAN')),
						E('th', { class: 'th' }, _('Domains / SNI')),
						E('th', { class: 'th' }, _('Class')),
						E('th', { class: 'th' }, _('Hits'))
					])),
					ruleBody
				])
			]),
			E('div', { class: 'cbi-section', style: 'margin-top:16px;' }, [
				E('h3', {}, _('Active Flows & RouteBinding Explanation')),
				E('table', { class: 'table' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Flow')),
						E('th', { class: 'th' }, _('Device / Tags')),
						E('th', { class: 'th' }, _('Source -> Dest')),
						E('th', { class: 'th' }, _('Actual Exit')),
						E('th', { class: 'th' }, _('Class')),
						E('th', { class: 'th' }, _('Policy / Rule')),
						E('th', { class: 'th' }, _('Rx / Tx Bytes')),
						E('th', { class: 'th' }, _('Action'))
					])),
					flowBody
				])
			])
		]));
	}
});
