'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

const callEvents = rpc.declare({ object: 'luci.nexora', method: 'events', expect: {} });
const callNetplan = rpc.declare({ object: 'luci.nexora', method: 'netplan', expect: {} });
const callDiag = rpc.declare({ object: 'luci.nexora', method: 'diagnostics', expect: {} });

return view.extend({
	load: function() {
		return Promise.all([
			callEvents().catch((err) => ({ error: String(err) })),
			callNetplan().catch((err) => ({ error: String(err) }))
		]);
	},

	render: function(data) {
		const evBody = E('tbody', {});
		const planPre = E('pre', { style: 'font-family:monospace;font-size:12px;overflow-x:auto;padding:10px;border:1px solid rgba(128,128,128,0.25);' });

		const renderEvents = (resp) => {
			evBody.innerHTML = '';
			if (!resp || resp.error) {
				evBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 4 }, [_('Unavailable: ') + ((resp && resp.error) || _('offline'))])));
				return;
			}
			const evs = (resp.events || []).slice().reverse();
			if (!evs.length) {
				evBody.appendChild(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 4 }, [_('No recorded events.')])));
				return;
			}
			evs.forEach((ev) => {
				evBody.appendChild(E('tr', { class: 'tr' }, [
					E('td', { class: 'td' }, [new Date((ev.timestamp || 0) * 1000).toLocaleString()]),
					E('td', { class: 'td' }, [(ev.severity || 'info').toUpperCase()]),
					E('td', { class: 'td' }, [ev.category || '-']),
					E('td', { class: 'td' }, [ev.message || ''])
				]));
			});
		};

		const renderNetplan = (p) => {
			if (!p || p.error) {
				planPre.textContent = (p && p.error) || _('Netplan unavailable');
				return;
			}
			planPre.textContent = [
				'# nftables',
				p.nft_ruleset || '',
				'# iproute2',
				...(p.ip_commands || []),
				'',
				'# rollback',
				...(p.rollback_commands || [])
			].join('\n');
		};

		renderEvents(data[0]);
		renderNetplan(data[1]);
		poll.add(() => callEvents().catch((err) => ({ error: String(err) })).then(renderEvents), 3);

		const exportBtn = E('button', {
			class: 'btn cbi-button cbi-button-action',
			click: () => callDiag().then((bundle) => {
				if (!bundle || bundle.error) {
					ui.addNotification(null, E('p', {}, [_('Diagnostics export failed: ') + ((bundle && bundle.error) || _('unavailable'))]), 'warning');
					return;
				}
				const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
				const url = URL.createObjectURL(blob);
				const a = document.createElement('a');
				a.href = url;
				a.download = 'nexora-diagnostics.json';
				document.body.appendChild(a);
				a.click();
				a.remove();
				setTimeout(() => URL.revokeObjectURL(url), 1000);
			}).catch((err) => {
				ui.addNotification(null, E('p', {}, [_('Diagnostics export failed: ') + String(err)]), 'warning');
			})
		}, [_('Export Redacted Diagnostics JSON')]);

		return E('div', { class: 'cbi-map' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;' }, [
				E('h2', { style: 'margin:0;' }, _('Events & Diagnostics')),
				exportBtn
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, _('Operational Timeline')),
				E('table', { class: 'table' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, _('Time')),
						E('th', { class: 'th' }, _('Severity')),
						E('th', { class: 'th' }, _('Category')),
						E('th', { class: 'th' }, _('Message'))
					])),
					evBody
				])
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, _('Linux Netplan Preview (nftables / iproute2)')),
				planPre
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
