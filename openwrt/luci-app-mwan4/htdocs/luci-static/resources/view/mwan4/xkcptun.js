'use strict';
'require view';
'require fs';
'require uci';
'require form';
'require ui';
'require poll';

var STATUS_PATH = '/tmp/xkcptun_status.json';

function readStatus() {
	return fs.read(STATUS_PATH).then(function(content) {
		try {
			return JSON.parse(content);
		} catch (e) {
			return null;
		}
	}).catch(function() {
		return null;
	});
}

function fmtBytes(value) {
	var n = Number(value) || 0;
	if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GiB';
	if (n >= 1048576) return (n / 1048576).toFixed(2) + ' MiB';
	if (n >= 1024) return (n / 1024).toFixed(1) + ' KiB';
	return Math.round(n) + ' B';
}

function fmtRate(bps) {
	var n = Number(bps) || 0;
	if (n >= 1000000) return (n / 1000000).toFixed(2) + ' Mbps';
	if (n >= 1000) return (n / 1000).toFixed(1) + ' Kbps';
	return Math.round(n) + ' bps';
}

function stateText(state) {
	switch (state) {
	case 'running': return _('Running');
	case 'starting': return _('Starting');
	case 'restarting': return _('Restarting');
	case 'error': return _('Error');
	case 'disabled': return _('Disabled');
	default: return state || _('Unknown');
	}
}

function stateClass(state) {
	switch (state) {
	case 'running': return 'ok';
	case 'starting':
	case 'restarting': return 'warn';
	case 'error': return 'bad';
	default: return 'muted';
	}
}

function tile(key, value) {
	return E('div', { 'class': 'xkcp-tile' }, [
		E('span', { 'class': 'xkcp-tile-key' }, key),
		E('span', { 'class': 'xkcp-tile-val' }, value)
	]);
}

function tunnelsTable(mon) {
	var tunnels = (mon && Array.isArray(mon.tunnels)) ? mon.tunnels : [];
	if (!tunnels.length)
		return E('div', { 'class': 'xkcp-empty' }, _('No active tunnels.'));

	var rows = tunnels.map(function(t) {
		var target = t.target_addr ? (t.target_addr + ':' + t.target_port) : '\u2014';
		var conns = (t.active_conns || 0) + ' / ' + (t.total_conns || 0);
		return E('tr', {}, [
			E('td', {}, t.name || '\u2014'),
			E('td', {}, (t.proxy_type || t.proto || '\u2014')),
			E('td', { 'class': 'xkcp-mono' }, String(t.local_port || '')),
			E('td', { 'class': 'xkcp-mono' }, target),
			E('td', {}, t.mode || '\u2014'),
			E('td', {}, t.fec ? 'On' : 'Off'),
			E('td', { 'class': 'xkcp-mono' }, conns),
			E('td', { 'class': 'xkcp-mono' }, fmtBytes(t.bytes_in) + ' / ' + fmtBytes(t.bytes_out)),
			E('td', { 'class': 'xkcp-mono' }, fmtRate(t.rx_rate_bps) + ' / ' + fmtRate(t.tx_rate_bps))
		]);
	});

	return E('div', { 'class': 'xkcp-table-wrap' }, [
		E('table', { 'class': 'xkcp-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, _('Tunnel')),
					E('th', {}, _('Type')),
					E('th', {}, _('Local Port')),
					E('th', {}, _('Target')),
					E('th', {}, _('Mode')),
					E('th', {}, _('FEC')),
					E('th', {}, _('Active / Total')),
					E('th', {}, _('In / Out')),
					E('th', {}, _('RX / TX'))
				])
			]),
			E('tbody', {}, rows)
		])
	]);
}

function statusNode(st) {
	if (!st)
		return E('div', { 'class': 'xkcp-status' }, [
			E('div', { 'class': 'xkcp-empty' }, _('No xkcptun status yet. Start mwan4 with xkcptun enabled.'))
		]);

	var mon = st.mon || {};
	var updated = Number(st.updated_at) || 0;
	var stale = updated > 0 && ((Date.now() / 1000) - updated) > (Number(st.stale_after_secs) || 6);
	var level = stateClass(st.state);
	var version = mon.version || '\u2014';
	var titleNodes = [
		E('span', { 'class': 'xkcp-title' }, _('xkcptun Acceleration')),
		E('span', { 'class': 'xkcp-pill xkcp-' + level }, stateText(st.state))
	];
	if (stale)
		titleNodes.push(E('span', { 'class': 'xkcp-pill xkcp-warn' }, _('Status stale')));

	var nodes = [
		E('div', { 'class': 'xkcp-header' }, [
			E('div', { 'class': 'xkcp-title-wrap' }, titleNodes),
			E('span', { 'class': 'xkcp-muted' }, (st.role || '') + ' \u00b7 v' + version)
		]),
		E('div', { 'class': 'xkcp-grid' }, [
			tile(_('State'), stateText(st.state)),
			tile(_('Uptime'), (Number(st.uptime_secs) || 0) + ' s'),
			tile(_('Restarts'), String(Number(st.restarts) || 0)),
			tile(_('Listen'), st.listen || '\u2014'),
			tile(_('Remote'), st.remote || '\u2014'),
			tile(_('Active Connections'), String(Number(mon.active_conns) || 0)),
			tile(_('Total In / Out'), fmtBytes(mon.bytes_in) + ' / ' + fmtBytes(mon.bytes_out)),
			tile(_('RX / TX Rate'), fmtRate(mon.rx_rate_bps) + ' / ' + fmtRate(mon.tx_rate_bps))
		]),
		tunnelsTable(mon)
	];

	if (st.last_error)
		nodes.push(E('div', { 'class': 'xkcp-error' }, _('Last error') + ': ' + st.last_error));

	return E('div', { 'class': 'xkcp-status' }, nodes);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('mwan4'),
			readStatus()
		]);
	},

	render: function(data) {
		var status = data[1];
		var style = E('style', {}, `
			.xkcp-page { --xk-line: var(--border-color, rgba(15,23,42,0.12)); --xk-muted: var(--muted-color, #6b7280); --xk-surface: var(--background-color, rgba(255,255,255,0.7)); --xk-ok: #10b981; --xk-warn: #f59e0b; --xk-bad: #ef4444; }
			.xkcp-status { margin-bottom: 18px; }
			.xkcp-header { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 12px; }
			.xkcp-title-wrap { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
			.xkcp-title { font-size: 18px; font-weight: 700; }
			.xkcp-pill { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; }
			.xkcp-ok { color: #047857; background: rgba(16,185,129,0.13); }
			.xkcp-warn { color: #b45309; background: rgba(245,158,11,0.14); }
			.xkcp-bad { color: #b91c1c; background: rgba(239,68,68,0.13); }
			.xkcp-muted { color: var(--muted-color, #6b7280); font-size: 13px; font-weight: 500; }
			.xkcp-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 12px; }
			.xkcp-tile { border: 1px solid var(--xk-line); border-radius: 9px; padding: 9px 11px; background: var(--xk-surface); display: flex; flex-direction: column; gap: 3px; }
			.xkcp-tile-key { color: var(--xk-muted); font-size: 12px; }
			.xkcp-tile-val { font-size: 14px; font-weight: 600; overflow-wrap: anywhere; }
			.xkcp-table-wrap { overflow-x: auto; border: 1px solid var(--xk-line); border-radius: 9px; }
			.xkcp-table { width: 100%; border-collapse: collapse; font-size: 13px; }
			.xkcp-table th, .xkcp-table td { padding: 7px 9px; border-bottom: 1px solid var(--xk-line); text-align: left; white-space: nowrap; }
			.xkcp-table th { color: var(--xk-muted); font-weight: 600; background: rgba(127,127,127,0.04); }
			.xkcp-table tbody tr:last-child td { border-bottom: 0; }
			.xkcp-mono { font-family: var(--font-monospace, monospace); }
			.xkcp-empty { color: var(--xk-muted); padding: 10px 0; }
			.xkcp-error { color: #b91c1c; font-size: 13px; margin-top: 8px; overflow-wrap: anywhere; }
		`);

		var wrap = E('div', { 'class': 'xkcp-status-wrap' }, statusNode(status));
		var root = E('div', { 'class': 'xkcp-page' }, [style, wrap]);
		var self = this;

		poll.add(function() {
			return readStatus().then(function(st) {
				while (wrap.firstChild)
					wrap.removeChild(wrap.firstChild);
				wrap.appendChild(statusNode(st));
			});
		}, 3);

		var m = new form.Map('mwan4', _('xkcptun Acceleration'));
		var s = m.section(form.NamedSection, 'xkcptun', 'xkcptun', _('xkcptun Tunnel'));
		s.addremove = false;
		s.anonymous = false;
		s.tab('basic', _('Basic'));
		s.tab('advanced', _('Advanced'));

		var o;
		o = s.taboption('basic', form.Flag, 'enabled', _('Enable xkcptun'));
		o.default = o.disabled;
		o.rmempty = false;
		o.description = _('Starts the xkcptun client/server and supervises it. Requires /usr/bin/xkcp_client or /usr/bin/xkcp_server.');

		o = s.taboption('basic', form.ListValue, 'role', _('Role'));
		o.value('client', _('Client (router -> VPS)'));
		o.value('server', _('Server (VPS)'));
		o.default = 'client';
		o.rmempty = false;
		o.depends('enabled', '1');

		o = s.taboption('basic', form.Value, 'remote_addr', _('Remote Server Address'));
		o.placeholder = 'vps.example.com';
		o.depends('enabled', '1');
		o.depends('role', 'client');
		o.rmempty = true;

		o = s.taboption('basic', form.Value, 'remote_port', _('Remote Server Port'));
		o.datatype = 'port';
		o.default = '9089';
		o.depends('enabled', '1');
		o.depends('role', 'client');

		o = s.taboption('basic', form.Value, 'key', _('Pre-shared Key'));
		o.password = true;
		o.depends('enabled', '1');
		o.rmempty = true;
		o.description = _('Must match on both ends.');

		o = s.taboption('basic', form.Value, 'listen_addr', _('Listen Address'));
		o.default = '0.0.0.0';
		o.depends('enabled', '1');
		o.description = _('Client: local SOCKS5/forward entry. Server: KCP UDP bind address.');

		o = s.taboption('basic', form.Value, 'listen_port', _('Listen Port'));
		o.datatype = 'port';
		o.default = '1080';
		o.depends('enabled', '1');

		o = s.taboption('basic', form.Value, 'mon_port', _('Monitor Port'));
		o.datatype = 'port';
		o.default = '9086';
		o.depends('enabled', '1');
		o.description = _('Loopback-only JSON status port used by this page.');

		o = s.taboption('basic', form.ListValue, 'proxy_type', _('Client Tunnel Type'));
		o.value('socks5', _('SOCKS5 proxy'));
		o.value('forward', _('TCP forward'));
		o.value('udp', _('UDP forward'));
		o.default = 'socks5';
		o.depends('enabled', '1');
		o.depends('role', 'client');

		o = s.taboption('basic', form.Value, 'target_addr', _('Target Address'));
		o.placeholder = '127.0.0.1';
		o.depends('enabled', '1');
		o.depends('role', 'client');
		o.rmempty = true;
		o.description = _('Used by TCP/UDP forward; leave empty for SOCKS5.');

		o = s.taboption('basic', form.Value, 'target_port', _('Target Port'));
		o.datatype = 'uinteger';
		o.default = '0';
		o.depends('enabled', '1');
		o.depends('role', 'client');
		o.rmempty = true;
		o.description = _('Required for TCP/UDP forward; 0 for SOCKS5.');

		o = s.taboption('basic', form.ListValue, 'mode', _('KCP Mode'));
		o.value('fast3', 'fast3');
		o.value('fast2', 'fast2');
		o.value('fast', 'fast');
		o.value('normal', 'normal');
		o.default = 'fast3';
		o.depends('enabled', '1');

		o = s.taboption('advanced', form.Value, 'mtu', _('MTU'));
		o.datatype = 'range(576,9000)';
		o.default = '1350';

		o = s.taboption('advanced', form.Value, 'sndwnd', _('Send Window'));
		o.datatype = 'uinteger';
		o.default = '1024';

		o = s.taboption('advanced', form.Value, 'rcvwnd', _('Receive Window'));
		o.datatype = 'uinteger';
		o.default = '1024';

		o = s.taboption('advanced', form.Value, 'datashard', _('FEC Data Shards'));
		o.datatype = 'range(1,64)';
		o.default = '10';

		o = s.taboption('advanced', form.Value, 'parityshard', _('FEC Parity Shards'));
		o.datatype = 'range(0,64)';
		o.default = '3';

		o = s.taboption('advanced', form.Flag, 'fec', _('Enable FEC'));
		o.default = o.enabled;

		o = s.taboption('advanced', form.Value, 'sockbuf', _('Socket Buffer (bytes)'));
		o.datatype = 'range(65536,67108864)';
		o.default = '4194304';

		o = s.taboption('advanced', form.Value, 'keepalive', _('Keepalive (s)'));
		o.datatype = 'range(1,3600)';
		o.default = '10';

		o = s.taboption('advanced', form.Value, 'restart_delay_secs', _('Restart Delay (s)'));
		o.datatype = 'range(1,300)';
		o.default = '3';

		o = s.taboption('advanced', form.Flag, 'syslog', _('Write to syslog'));
		o.default = o.disabled;

		o = s.taboption('advanced', form.Value, 'log_level', _('Log Level'));
		o.datatype = 'range(0,7)';
		o.default = '2';

		o = s.taboption('advanced', form.Value, 'binary', _('Binary Path'));
		o.placeholder = _('auto by role');
		o.rmempty = true;

		o = s.taboption('advanced', form.Value, 'config_path', _('Generated TOML Path'));
		o.default = '/var/etc/xkcptun.toml';
		o.rmempty = false;

		return m.render().then(function(formNode) {
			root.appendChild(formNode);
			return root;
		});
	},

	handleSaveApply: function(ev, mode) {
		return this.super('handleSaveApply', [ev, mode]).then(function() {
			ui.addNotification(null, E('p', _('xkcptun configuration saved; mwan4 will restart the tunnel.')), 'info');
		});
	}
});
