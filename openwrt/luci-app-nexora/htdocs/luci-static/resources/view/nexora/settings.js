'use strict';
'require view';
'require form';
'require rpc';
'require uci';
'require ui';

const callKeygen = rpc.declare({ object: 'luci.nexora', method: 'keygen', params: ['ref'], expect: {} });

return view.extend({
	load: function() {
		return uci.load('nexora').then(() => {
			if (!uci.get('nexora', 'main')) uci.add('nexora', 'globals', 'main');
			if (!uci.get('nexora', 'dns')) uci.add('nexora', 'dns', 'dns');
			if (!uci.get('nexora', 'sni')) uci.add('nexora', 'sni', 'sni');
		});
	},

	render: function() {
		const m = new form.Map('nexora', _('Nexora Interfaces & Gateways'),
			_('Configure Edge credentials, physical WAN path budgets, remote Gateways, and Egress TUN domains. All rate fields are explicit bits per second (bps).'));

		// Globals & Identity
		const g = m.section(form.NamedSection, 'main', 'globals', _('Global & Identity'));
		g.anonymous = false;

		let o = g.option(form.Flag, 'enabled', _('Enable Nexora'));
		o.rmempty = false;

		g.option(form.Value, 'key_ref', _('Credential Label (non-secret)'));
		g.option(form.Value, 'origin_edge_id', _('Origin Edge ID for Device Tags (optional)'));
		g.option(form.DynamicList, 'lease_file', _('Extra DHCP Lease Files (optional)'));
		g.option(form.Value, 'edge_id', _('Edge ID (32 hex chars)'));
		g.option(form.Value, 'gateway_id', _('Gateway ID (32 hex chars)'));
		g.option(form.Value, 'handle', _('Peer Handle (16 hex chars)'));
		o = g.option(form.Value, 'psk', _('Pre-Shared Key (32 hex chars)'));
		o.password = true;

		o = g.option(form.Button, '_keygen', _('Generate Credentials'));
		o.inputtitle = _('Generate New Key Material');
		o.onclick = () => {
			const ref = uci.get('nexora', 'main', 'key_ref') || 'edge-openwrt';
			return callKeygen(ref).then((res) => {
				if (!res || res.error || !res.psk) {
					ui.addNotification(null, E('p', {}, [_('Credential generation failed: ') + ((res && res.error) || _('unknown error'))]), 'warning');
					return;
				}
				ui.showModal(_('Generated Credential Pair'), [
					E('p', {}, [_('Copy these values into both Edge and Gateway configuration:')]),
					E('pre', { style: 'font-family:monospace;font-size:12px;' }, [JSON.stringify(res, null, 2)]),
					E('div', { class: 'right' }, E('button', { class: 'btn', click: ui.hideModal }, [_('Close')]))
				]);
			}).catch((err) => {
				ui.addNotification(null, E('p', {}, [_('Credential generation failed: ') + String(err)]), 'warning');
			});
		};

		g.option(form.Value, 'network_domain', _('Network Domain ID')).datatype = 'uinteger';
		g.option(form.DynamicList, 'allowed_egress', _('Authorized Egress IDs')).datatype = 'uinteger';
		g.option(form.DynamicList, 'allowed_prefix', _('Authorized LAN Source Prefixes'));
		g.option(form.DynamicList, 'local_prefix', _('Local Direct Bypass Prefixes'));
		o = g.option(form.Flag, 'enable_linux_net', _('Manage Linux TUN / nftables / Policy Routes'));
		o.default = '1';
		o.rmempty = false;
		g.option(form.Value, 'nft_table', _('Isolated nftables Table Name'));
		g.option(form.Value, 'mark_mask', _('Firewall Mark Mask (Swanix-safe)'));
		g.option(form.Value, 'mark_shift', _('Firewall Mark Bit Shift')).datatype = 'range(0,31)';
		g.option(form.Value, 'route_rule_base_prio', _('Policy Route Base Priority')).datatype = 'uinteger';
		o = g.option(form.Flag, 'swanix_compat', _('Swanix Mark Compatibility'));
		o.default = '1';
		o.rmempty = false;
		g.option(form.Value, 'listen_addr', _('Local Management API Address'));
		o = g.option(form.Value, 'api_token', _('Management API Bearer Token (optional)'));
		o.password = true;
		g.option(form.Value, 'max_flows', _('Max Active Flows')).datatype = 'uinteger';
		g.option(form.Value, 'max_paths', _('Max Active Paths')).datatype = 'range(1,64)';
		o = g.option(form.ListValue, 'schedule_mode', _('Multi-WAN Schedule Mode'));
		o.value('eat', _('Smart EAT (latency & bandwidth aware, best for 5G)'));
		o.value('weighted', _('Fixed Ratio / Weighted (by WAN weight or bandwidth)'));
		o.value('equal', _('Equal 1:1 (strict byte-balanced across online WANs)'));
		o.default = 'eat';
		o = g.option(form.ListValue, 'priority_policy', _('WAN Priority Policy'));
		o.value('overflow', _('Tiered Overflow (use higher-priority WANs first, spill excess when full)'));
		o.value('strict', _('Strict Failover (use lower-priority WANs only when higher tiers are offline)'));
		o.default = 'overflow';
		g.option(form.Value, 'suspend_ttl_sec', _('Session Suspend TTL (sec)')).datatype = 'uinteger';
		g.option(form.Value, 'recovery_max_attempts', _('Finite ARQ Max Attempts')).datatype = 'range(0,4)';
		g.option(form.Value, 'recovery_deadline_ms', _('ARQ Deadline (ms)')).datatype = 'uinteger';
		g.option(form.Value, 'max_repair_ratio', _('Max Repair Overhead Ratio (0..1)')).datatype = 'and(ufloat,range(0,1))';
		o = g.option(form.Flag, 'allow_realtime_dup', _('Allow Realtime Packet Duplication'));
		o.rmempty = false;

		// WANs
		const w = m.section(form.GridSection, 'wan', _('Physical WAN Paths'));
		w.addremove = true;
		w.anonymous = false;

		o = w.option(form.Flag, 'enabled', _('Enable'));
		o.default = '1';
		o.rmempty = false;
		w.option(form.Value, 'id', _('WAN ID')).datatype = 'uinteger';
		w.option(form.Value, 'name', _('Name'));
		w.option(form.Value, 'interface', _('Linux Interface'));
		o = w.option(form.Value, 'local_addr', _('Local Source IP'));
		o.modalonly = true;
		o = w.option(form.Value, 'gateway_via', _('Next-Hop Gateway (IPv4/v6)'));
		o.modalonly = true;
		o = w.option(form.Value, 'gateway_via_v6', _('Next-Hop IPv6 Gateway (dual-stack)'));
		o.modalonly = true;
		w.option(form.Value, 'mark', _('SO_MARK'));
		w.option(form.Value, 'route_table', _('Route Table')).datatype = 'uinteger';
		w.option(form.Value, 'uplink_bps', _('Uplink Budget (bps)')).datatype = 'uinteger';
		w.option(form.Value, 'downlink_bps', _('Downlink Budget (bps)')).datatype = 'uinteger';
		o = w.option(form.Value, 'priority', _('Priority Tier (1 = highest)'));
		o.datatype = 'range(1,255)';
		o.default = '1';
		o.placeholder = '1';
		o = w.option(form.Value, 'weight', _('Fixed-Ratio Weight (0 = auto)'));
		o.datatype = 'uinteger';
		o.placeholder = '0';
		o = w.option(form.Value, 'bottleneck_group', _('Shared Bottleneck Group'));
		o.modalonly = true;
		o = w.option(form.Flag, 'independent', _('Independent Upstream'));
		o.rmempty = false;
		o.modalonly = true;
		o = w.option(form.Value, 'cost', _('Path Cost'));
		o.datatype = 'uinteger';
		o.modalonly = true;

		// Gateways
		const gw = m.section(form.GridSection, 'gateway', _('Remote Gateways'));
		gw.addremove = true;
		gw.anonymous = false;

		o = gw.option(form.Flag, 'enabled', _('Enable'));
		o.default = '1';
		o.rmempty = false;
		gw.option(form.Value, 'id', _('Gateway Key'));
		gw.option(form.Value, 'name', _('Display Name'));
		gw.option(form.Value, 'bootstrap_addr', _('Bootstrap TCP Address (host:port)'));
		o = gw.option(form.DynamicList, 'udp_endpoint', _('UDP Data Endpoints (ip:port)'));
		o.modalonly = true;
		o = gw.option(form.ListValue, 'addr_family', _('Outer Address Family'));
		o.value('4', 'IPv4');
		o.value('6', 'IPv6');
		o = gw.option(form.ListValue, 'transport_mode', _('Data Transport Mode'));
		o.value('udp', _('Native UDP (default)'));
		o.value('tcp', _('Native Multi-Path TCP'));
		o.default = 'udp';
		o = gw.option(form.Flag, 'allow_tcp_fallback', _('Allow Explicit TCP Degraded Carrier'));
		o.default = '1';
		o.rmempty = false;

		// Egresses
		const eg = m.section(form.GridSection, 'egress', _('Egress Domains'));
		eg.addremove = true;
		eg.anonymous = false;

		eg.option(form.Value, 'id', _('Egress ID')).datatype = 'uinteger';
		eg.option(form.Value, 'name', _('Name'));
		o = eg.option(form.Value, 'epoch', _('Egress Epoch'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		eg.option(form.Value, 'gateway_id', _('Owner Gateway'));
		eg.option(form.Value, 'tun_name', _('TUN Device'));
		eg.option(form.Value, 'tun_mtu', _('TUN MTU (>=1280)')).datatype = 'range(1280,9000)';
		o = eg.option(form.Value, 'tun_addr_v4', _('TUN IPv4 CIDR'));
		o.modalonly = true;
		o = eg.option(form.Value, 'tun_addr_v6', _('TUN IPv6 CIDR'));
		o.modalonly = true;
		o = eg.option(form.ListValue, 'ipv6_mode', _('IPv6 Mode'));
		o.value('disabled', _('Disabled'));
		o.value('routed_prefix', _('Routed Prefix'));
		o.value('nat66', _('NAT66'));
		o = eg.option(form.DynamicList, 'ipv6_prefix', _('Delegated IPv6 Prefixes'));
		o.modalonly = true;
		o = eg.option(form.DynamicList, 'allowed_path', _('Allowed Path IDs (optional)'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		o = eg.option(form.DynamicList, 'dns_upstream', _('Per-Egress DNS Upstreams (optional)'));
		o.modalonly = true;
		eg.option(form.Value, 'uplink_bps', _('Uplink Cap (bps)')).datatype = 'uinteger';
		eg.option(form.Value, 'downlink_bps', _('Downlink Cap (bps)')).datatype = 'uinteger';
		o = eg.option(form.Value, 'cost', _('Egress Cost'));
		o.datatype = 'uinteger';
		o.modalonly = true;

		// Egress Groups
		const grp = m.section(form.GridSection, 'egress_group', _('Egress Groups'));
		grp.addremove = true;
		grp.anonymous = false;

		grp.option(form.Value, 'name', _('Group Name'));
		o = grp.option(form.ListValue, 'strategy', _('Selection Strategy'));
		o.value('priority', _('Priority Order'));
		o.value('least_flows', _('Least Active Flows'));
		o.value('lowest_cost', _('Lowest Cost'));
		grp.option(form.DynamicList, 'egress_id', _('Member Egress IDs')).datatype = 'uinteger';

		// Split-Horizon DNS Forwarder
		const d = m.section(form.NamedSection, 'dns', 'dns', _('Split-Horizon DNS Forwarder'));
		d.anonymous = false;
		d.addremove = false;
		o = d.option(form.Flag, 'enabled', _('Enable Split-Horizon DNS Forwarder'));
		o.rmempty = false;
		d.option(form.Value, 'listen_addr', _('DNS Listen Address (host:port)'));
		o = d.option(form.ListValue, 'protocol', _('DNS Listen Protocol'));
		o.value('both', _('UDP + TCP'));
		o.value('udp', _('UDP only'));
		o.value('tcp', _('TCP only'));
		o.default = 'both';
		d.option(form.DynamicList, 'allow_source', _('Allowed DNS Client CIDRs (optional)'));
		d.option(form.DynamicList, 'direct_upstream', _('Direct / Local DNS Upstreams (udp:// or tcp://)'));
		d.option(form.DynamicList, 'remote_upstream', _('Remote Egress DNS Upstreams (udp:// or tcp://)'));
		d.option(form.DynamicList, 'bootstrap_upstream', _('Bootstrap DNS Upstreams (Gateway hostname resolution)'));
		o = d.option(form.Flag, 'filter_aaaa_on_v6_disabled', _('Filter AAAA when Egress IPv6 Disabled'));
		o.default = '1';
		o.rmempty = false;
		d.option(form.Value, 'min_ttl_sec', _('Min Dynamic Set TTL (sec)')).datatype = 'uinteger';
		d.option(form.Value, 'max_ttl_sec', _('Max Dynamic Set TTL (sec)')).datatype = 'uinteger';
		o = d.option(form.Flag, 'dnsmasq_compat', _('Auto-configure OpenWrt dnsmasq Upstream Forwarding'));
		o.rmempty = false;

		// TLS / QUIC SNI Routing
		const sn = m.section(form.NamedSection, 'sni', 'sni', _('TLS / QUIC SNI Routing'));
		sn.anonymous = false;
		sn.addremove = false;
		o = sn.option(form.Flag, 'enabled', _('Enable SNI Routing'));
		o.rmempty = false;
		o = sn.option(form.ListValue, 'mode', _('SNI Inspection Mode'));
		o.value('observe', _('Observe (passive TUN TLS/QUIC SNI -> nft dynamic set)'));
		o.value('redirect', _('Redirect (transparent TCP REDIRECT for first-connection SNI + passive QUIC)'));
		o = sn.option(form.Value, 'listen_addr', _('Transparent SNI Listener (Redirect mode)'));
		o.placeholder = ':9443';
		sn.option(form.DynamicList, 'port', _('Redirected TLS Ports')).datatype = 'range(1,65535)';
		sn.option(form.Value, 'cache_ip_ttl_sec', _('Observed SNI IP Cache TTL (sec)')).datatype = 'uinteger';

		// Device Directory & Tags
		const dev = m.section(form.GridSection, 'device', _('Device Directory & Tags'));
		dev.addremove = true;
		dev.anonymous = false;
		dev.option(form.Value, 'id', _('Device ID'));
		dev.option(form.Value, 'name', _('Device Name'));
		dev.option(form.DynamicList, 'tag', _('Policy Tags'));
		o = dev.option(form.DynamicList, 'mac', _('Bound MAC Addresses'));
		o.modalonly = true;
		o = dev.option(form.DynamicList, 'ip', _('Static IP Addresses'));
		o.modalonly = true;
		o = dev.option(form.DynamicList, 'prefix', _('Device Subnets (CIDR)'));
		o.modalonly = true;
		o = dev.option(form.DynamicList, 'hostname', _('DHCP Hostnames'));
		o.modalonly = true;
		o = dev.option(form.Flag, 'require_tag_routing', _('Require Tag Context on Gateway'));
		o.rmempty = false;
		o.modalonly = true;

		return m.render();
	}
});
