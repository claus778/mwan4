'use strict';
'require view';
'require fs';
'require rpc';
'require uci';
'require ui';
'require form';
'require poll';

var CLOCK_SKEW_TOLERANCE_SECS = 300;
var lastSeenUpdatedAt = null;
var lastSeenLocalMs = null;
var TREND_LEN = 60;
var trendHistory = {};
var peakRxBps = 0;
var peakTxBps = 0;
var chartMetric = 'rtt'; /* 'rtt' | 'rate' */
var activeTopTab = 'monitor'; /* 'monitor' | 'config' */
var currentPollSecs = 2;

var callNetworkInterfaceDump = rpc.declare({
	object: 'network.interface',
	method: 'dump',
	expect: { 'interface': [] }
});

var WAN_PALETTE = [
	'#10b981', /* emerald */
	'#3b82f6', /* blue */
	'#8b5cf6', /* violet */
	'#f59e0b', /* amber */
	'#06b6d4', /* cyan */
	'#ec4899', /* pink */
	'#14b8a6', /* teal */
	'#f97316'  /* orange */
];

var SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs, children) {
	var el = document.createElementNS(SVG_NS, tag);
	if (attrs) {
		Object.keys(attrs).forEach(function(k) {
			if (attrs[k] !== undefined && attrs[k] !== null)
				el.setAttribute(k, String(attrs[k]));
		});
	}
	if (children) {
		for (var i = 0; i < children.length; i++) {
			if (children[i]) el.appendChild(children[i]);
		}
	}
	return el;
}

function wanColor(index) {
	return WAN_PALETTE[index % WAN_PALETTE.length];
}

function readStatusJson() {
	return fs.read('/tmp/mwan4_status.json').then(function(content) {
		try {
			return JSON.parse(content);
		} catch (e) {
			return null;
		}
	}).catch(function() {
		return null;
	});
}

function isIgnoredNetdev(name) {
	if (!name) return true;
	if (name === 'lo' || name === 'br-lan' ||
	    name === 'sit0' || name === 'gre0' || name === 'gretap0' ||
	    name === 'erspan0' || name === 'ip6tnl0' || name === 'ip6gre0' ||
	    name === 'teql0')
		return true;
	if (name.indexOf('ifb') === 0)
		return true;
	return false;
}

function listNetdevs() {
	return fs.list('/sys/class/net').then(function(list) {
		var names = [];
		(list || []).forEach(function(entry) {
			var name = (typeof entry === 'string') ? entry : (entry && entry.name);
			if (name && !isIgnoredNetdev(name))
				names.push(name);
		});
		names.sort();
		return names;
	}).catch(function() {
		return [];
	});
}

function dumpUbusInterfaces() {
	return callNetworkInterfaceDump().catch(function() {
		return [];
	});
}

function resolveUciLogicalDevice(netIfacesByName, logicalName) {
	var visited = {};
	var cur = logicalName;
	for (var depth = 0; depth < 4; depth++) {
		if (!cur || visited[cur]) return null;
		visited[cur] = true;
		var sec = netIfacesByName[cur];
		if (!sec) return null;
		var proto = String(sec.proto || '').toLowerCase();
		if (proto === 'pppoe') return 'pppoe-' + cur;
		if (proto === 'ppp') return 'ppp-' + cur;
		if (proto === 'pppoa') return 'pppoa-' + cur;
		if (proto === 'pptp') return 'pptp-' + cur;
		if (proto === 'l2tp') return 'l2tp-' + cur;
		if (proto === '3g') return '3g-' + cur;
		if (proto === 'wireguard') return cur;
		var rawDev = sec.device || sec.ifname || '';
		var first = String(rawDev).trim().split(/\s+/)[0] || '';
		if (!first) return null;
		if (first.charAt(0) === '@') {
			cur = first.slice(1);
			continue;
		}
		return first;
	}
	return null;
}

function buildInterfaceChoices(netdevs, ubusIfaces) {
	var netIfacesByName = {};
	var devToLogical = {};
	var logicalToDev = {};
	var ordered = [];
	var added = {};

	function linkDevLogical(dev, logical) {
		if (!dev || isIgnoredNetdev(dev)) return;
		if (!devToLogical[dev]) devToLogical[dev] = [];
		if (logical && devToLogical[dev].indexOf(logical) === -1)
			devToLogical[dev].push(logical);
		if (logical && !logicalToDev[logical])
			logicalToDev[logical] = dev;
	}

	uci.sections('network', 'interface').forEach(function(sec) {
		if (sec['.name']) netIfacesByName[sec['.name']] = sec;
	});

	(ubusIfaces || []).forEach(function(item) {
		if (!item || !item.interface) return;
		var logical = item.interface;
		if (logical === 'loopback' || logical === 'lan') return;
		var dev = item.l3_device || item.device || '';
		if (dev) linkDevLogical(dev, logical);
	});

	Object.keys(netIfacesByName).forEach(function(logical) {
		if (logical === 'loopback' || logical === 'lan') return;
		var dev = resolveUciLogicalDevice(netIfacesByName, logical);
		if (dev) linkDevLogical(dev, logical);
	});

	function addChoice(val, label) {
		if (!val || added[val]) return;
		added[val] = true;
		ordered.push({ value: val, label: label || val });
	}

	/* 1. 优先列出已绑定 OpenWrt 逻辑接口的实际物理/L3 设备（例如 lan1 (wan1) / pppoe-wan2 (wan2)） */
	Object.keys(devToLogical).sort().forEach(function(dev) {
		var tags = devToLogical[dev].filter(function(n) { return n !== dev; });
		var label = tags.length ? (dev + ' (' + tags.join(', ') + ')') : dev;
		addChoice(dev, label);
	});

	/* 2. 列出系统中所有真实 Linux 网络设备（/sys/class/net） */
	(netdevs || []).forEach(function(dev) {
		addChoice(dev, dev);
	});

	/* 3. 列出 OpenWrt Network -> Devices 中用户创建的自定义设备（VLAN / macvlan / bridge 等） */
	uci.sections('network', 'device').forEach(function(sec) {
		var dev = sec.name;
		if (dev && !isIgnoredNetdev(dev)) {
			var label = sec.type ? (dev + ' [' + sec.type + ']') : dev;
			addChoice(dev, label);
		}
	});

	/* 4. 保留已在 mwan4 配置中填写的现有接口名（包括逻辑名如 wan1，后端也会自动映射） */
	uci.sections('mwan4', 'interface').forEach(function(sec) {
		var existing = sec.name || sec['.name'];
		if (!existing) return;
		var mapped = logicalToDev[existing];
		var label = (mapped && mapped !== existing) ? (existing + ' \u2192 ' + mapped) : existing;
		addChoice(existing, label);
	});

	return ordered;
}

function computeFreshness(statusData) {
	if (!statusData || !statusData.updated_at)
		return 'missing';
	var staleAfter = Number(statusData.stale_after_secs) || 10;
	var updated = Number(statusData.updated_at);
	var nowMs = Date.now();

	if (lastSeenUpdatedAt === null) {
		lastSeenUpdatedAt = updated;
		var initAge = nowMs / 1000 - updated;
		if (initAge > staleAfter)
			return 'stale';
		if (initAge < -CLOCK_SKEW_TOLERANCE_SECS)
			return 'skew';
		lastSeenLocalMs = nowMs;
		return 'fresh';
	}

	if (updated > lastSeenUpdatedAt) {
		lastSeenUpdatedAt = updated;
		lastSeenLocalMs = nowMs;
		return 'fresh';
	}

	if (lastSeenLocalMs !== null) {
		if ((nowMs - lastSeenLocalMs) / 1000 <= staleAfter)
			return 'fresh';
		return 'stale';
	}

	var age = nowMs / 1000 - updated;
	if (age > staleAfter)
		return 'stale';
	if (age < -CLOCK_SKEW_TOLERANCE_SECS)
		return 'skew';
	return 'fresh';
}

function findCardByName(container, name) {
	if (!container) return null;
	var cards = container.querySelectorAll('.mwan4-card');
	for (var i = 0; i < cards.length; i++) {
		if (cards[i].getAttribute('data-iface') === name)
			return cards[i];
	}
	return null;
}

function dot(level, role, pulse) {
	var cls = 'mwan4-dot ' + (level || 'muted') + (pulse ? ' mwan4-pulse' : '');
	var attr = { 'class': cls };
	if (role) attr['data-role'] = role;
	return E('i', attr);
}

function rttLevel(ms) {
	if (ms > 150) return 'bad';
	if (ms > 60) return 'warn';
	return 'ok';
}

function lossLevel(pct) {
	if (pct > 50) return 'bad';
	if (pct > 10) return 'warn';
	return 'ok';
}

function loadLevel(pct) {
	if (pct >= 85) return 'bad';
	if (pct >= 65) return 'warn';
	return 'ok';
}

function runLevel(fresh) {
	if (fresh === 'fresh') return 'ok';
	if (fresh === 'stale') return 'bad';
	return 'muted';
}

function runText(fresh) {
	if (fresh === 'fresh') return _('Running');
	if (fresh === 'stale') return _('Stopped');
	if (fresh === 'missing') return _('No Status');
	return _('Clock Skew');
}

function stateLevel(iface) {
	if (iface.state !== 'UP') return 'bad';
	return iface.degraded ? 'warn' : 'ok';
}

function stateText(iface) {
	if (iface.state !== 'UP') return _('Offline');
	return iface.degraded ? _('Degraded') : _('Online');
}

function formatUptime(secs) {
	secs = Number(secs);
	if (!isFinite(secs) || secs < 0) return '';
	var d = Math.floor(secs / 86400);
	var h = Math.floor((secs % 86400) / 3600);
	var m = Math.floor((secs % 3600) / 60);
	if (d > 0) return d + 'd ' + h + 'h';
	if (h > 0) return h + 'h ' + m + 'm';
	if (m > 0) return m + 'm ' + Math.floor(secs % 60) + 's';
	return Math.floor(secs) + 's';
}

function formatCount(n) {
	n = Number(n) || 0;
	if (n >= 1000000) return (n / 1000000).toFixed(2) + 'M';
	if (n >= 1000) return (n / 1000).toFixed(1) + 'K';
	return String(n);
}

function formatRate(bps) {
	bps = Number(bps);
	if (!isFinite(bps) || bps <= 0) return '0 bps';
	if (bps < 1000) return Math.round(bps) + ' bps';
	var units = ['Kbps', 'Mbps', 'Gbps', 'Tbps'];
	var v = bps / 1000, i = 0;
	while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
	if (v >= 999.5 && i < units.length - 1) { v /= 1000; i++; }
	return (v >= 100 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[i];
}

function rateValue(iface, key) {
	var v = iface[key];
	return (v === undefined || v === null) ? '--' : formatRate(v);
}

function cardAlert(iface, fresh) {
	if (fresh === 'stale')
		return _('Status expired: daemon may have stopped.');
	if (fresh === 'skew')
		return _('Clock skew detected: status freshness cannot be verified.');
	if (fresh === 'missing')
		return _('Waiting for daemon status...');
	if (iface.local_condition && iface.last_error)
		return _('Local error: ') + iface.last_error;
	if (iface.last_error)
		return _('Probe error: ') + iface.last_error;
	if (iface.degraded)
		return _('Degraded: excluded from ECMP until packet loss recovers.');
	return '';
}

function cardClass(iface, fresh) {
	var cls = 'mwan4-card';
	if (iface.state !== 'UP')
		cls += ' mwan4-card-down';
	else if (iface.degraded)
		cls += ' mwan4-card-degraded';
	if (fresh === 'stale' || fresh === 'skew' || fresh === 'missing')
		cls += ' mwan4-card-stale';
	if (iface.local_condition)
		cls += ' mwan4-card-local';
	return cls;
}

function statusAgeText(statusData) {
	if (!statusData || !statusData.updated_at)
		return '--';
	var up = (statusData.uptime_secs !== undefined && statusData.uptime_secs !== null)
		? (_('Uptime') + ' ' + formatUptime(statusData.uptime_secs) + ' · ')
		: '';
	var age = Date.now() / 1000 - statusData.updated_at;
	if (age < -CLOCK_SKEW_TOLERANCE_SECS)
		return up + _('Clock Skew');
	if (age < 60)
		return up + Math.max(0, Math.round(age)) + 's ' + _('ago');
	var minutes = Math.floor(age / 60);
	if (minutes < 60)
		return up + minutes + 'm ' + _('ago');
	return up + Math.floor(minutes / 60) + 'h ' + _('ago');
}

function engineInfo(statusData) {
	if (!statusData) return { level: 'muted', text: _('Unknown'), title: '' };
	var nf = statusData.nft;
	if (nf && nf.active) {
		return {
			level: 'info',
			text: _('NSS / nft ct-mark'),
			title: _('Minimal nftables first-packet ct-mark + single-path fwmark tables (Qualcomm NSS/ECM hardware offload compatible)')
		};
	}
	if (statusData.ecmp_variant === 'resilient') {
		return {
			level: 'ok',
			text: _('Resilient 240B'),
			title: _('Linux Resilient Nexthop Group (240 buckets)')
		};
	}
	if (statusData.ecmp_variant === 'standard') {
		return {
			level: 'warn',
			text: _('Standard ECMP'),
			title: _('Standard Linux Multipath ECMP')
		};
	}
	return { level: 'muted', text: _('Single / Idle'), title: '' };
}

function weightModeLabel(mode) {
	if (mode === 'aggregate') return _('Bandwidth Aggregation (multi-flow)');
	if (mode === 'quality') return _('Quality-aware');
	return _('Static');
}

function nftBalanceModeLabel(mode) {
	if (mode === 'src_dst') return _('Source+Dest Hash');
	return _('Per-flow SWRR');
}

function routeInfo(statusData) {
	var text = (statusData && statusData.active_routes) ? statusData.active_routes : _('Unknown');
	var level = 'info';
	if (text.indexOf('ECMP') !== -1 || text.indexOf('Primary') !== -1) {
		level = 'ok';
	} else if (text.indexOf('Failover') !== -1 || text.indexOf('Backup') !== -1) {
		level = 'warn';
	} else if (text.indexOf('DOWN') !== -1) {
		level = 'bad';
	}
	var shortText = text.replace(/^Multipath\s+/, '');
	return { level: level, text: shortText, title: text };
}

function wanSummary(statusData) {
	var list = (statusData && statusData.interfaces) ? statusData.interfaces : [];
	var up = 0, degraded = 0, tx = 0, rx = 0;
	for (var i = 0; i < list.length; i++) {
		if (list[i].state === 'UP') up++;
		if (list[i].degraded) degraded++;
		tx += list[i].tx_bps || 0;
		rx += list[i].rx_bps || 0;
	}
	if (rx > peakRxBps) peakRxBps = rx;
	if (tx > peakTxBps) peakTxBps = tx;
	if (!list.length)
		return { level: 'muted', text: '0 / 0', sub: _('No WAN configured'), tx: 0, rx: 0 };
	var sub;
	if (up === 0) sub = _('All Links Offline');
	else if (degraded > 0) sub = degraded + ' ' + _('Degraded');
	else if (up < list.length) sub = (list.length - up) + ' ' + _('Offline');
	else sub = _('All Healthy');
	return {
		level: up === 0 || up < list.length ? 'bad' : (degraded ? 'warn' : 'ok'),
		text: up + ' / ' + list.length,
		sub: sub,
		tx: tx,
		rx: rx
	};
}

function rttText(iface) { return iface.state === 'UP' ? (Number(iface.rtt_ms) || 0).toFixed(1) + ' ms' : '--'; }
function jitterText(iface) { return iface.state === 'UP' ? (Number(iface.jitter_ms) || 0).toFixed(1) + ' ms' : '--'; }
function lossText(iface) { return (Number(iface.loss_rate) || 0).toFixed(1) + '%'; }

function pwText(iface) {
	var w = String(iface.weight);
	if (iface.effective_weight !== undefined && iface.effective_weight !== iface.weight)
		w = iface.weight + ' \u2192 ' + iface.effective_weight;
	return iface.metric ? (w + ' (P:' + iface.metric + ')') : w;
}

function loadBadgeText(iface) {
	if (iface.state !== 'UP' || iface.load_pct === undefined || iface.load_pct === null)
		return '';
	var text = iface.load_pct.toFixed(0) + '%';
	if (iface.load_pressure) text += ' · ' + _('load pressure');
	return text;
}

function policyText(statusData) {
	var list = (statusData && statusData.policies) ? statusData.policies : [];
	if (!list.length) return null;
	return list.map(function(p) {
		return p.name + '\u2192' + p.interface + (p.active ? '' : _(' (inactive)'));
	}).join(', ');
}

function hashInfo(statusData) {
	var h = statusData && statusData.hash;
	if (!h) return { level: 'muted', text: _('Unknown'), title: '' };
	var policy = (h.policy === null || h.policy === undefined) ? 'n/a' : h.policy;
	var detail = 'policy=' + policy + ' fields=' + (h.fields_desc || 'n/a');
	return {
		level: h.l3_only ? 'warn' : 'ok',
		text: h.l3_only ? _('L3 Hash') : _('L4 Hash'),
		title: detail
	};
}

function succText(iface) { return _('OK') + ' ' + iface.consecutive_successes; }
function toText(iface) { return _('Timeout') + ' ' + iface.consecutive_timeouts; }

function setText(el, txt) {
	if (el && el.textContent !== txt) el.textContent = txt;
}
function setCls(el, cls) {
	if (el && el.className !== cls) el.className = cls;
}
function setW(el, w) {
	if (el && el.style.width !== w) el.style.width = w;
}
function setTitle(el, t) {
	if (el && el.title !== t) el.title = t;
}
function pick(root, role) {
	return root ? root.querySelector('[data-role="' + role + '"]') : null;
}

/* ---- Smooth SVG Area Sparkline (zero external deps, incremental DOM updates) ---- */
function buildSparkPaths(iface, metric) {
	var h = trendHistory[iface.name] || [];
	var W = 240, H = 48, padTop = 4, padBot = 3;
	var plotH = H - padTop - padBot;
	var vals = [];
	var maxVal = metric === 'rate' ? 1000000 : 50; /* min ceiling: 1 Mbps or 50 ms */

	for (var i = 0; i < h.length; i++) {
		var s = h[i];
		var v = null;
		if (metric === 'rate') {
			v = (s.rx || 0) + (s.tx || 0);
		} else if (s.up && s.rtt !== null) {
			v = s.rtt;
		}
		if (v !== null && v > maxVal) maxVal = v;
		vals.push(v);
	}

	var offset = TREND_LEN - vals.length;
	var step = W / Math.max(1, TREND_LEN - 1);
	var linePts = [];
	var areaD = '';
	var segPts = [];

	function flushSegment() {
		if (!segPts.length) return;
		var first = segPts[0], last = segPts[segPts.length - 1];
		var d = 'M' + first[0].toFixed(1) + ',' + first[1].toFixed(1);
		for (var j = 1; j < segPts.length; j++) {
			d += ' L' + segPts[j][0].toFixed(1) + ',' + segPts[j][1].toFixed(1);
		}
		linePts.push(d);
		areaD += d + ' L' + last[0].toFixed(1) + ',' + H + ' L' + first[0].toFixed(1) + ',' + H + ' Z ';
		segPts = [];
	}

	for (var k = 0; k < vals.length; k++) {
		if (vals[k] === null) {
			flushSegment();
			continue;
		}
		var x = (offset + k) * step;
		var ratio = Math.min(1, Math.max(0, vals[k] / maxVal));
		var y = padTop + plotH * (1 - ratio);
		segPts.push([x, y]);
	}
	flushSegment();

	var peakLabel = metric === 'rate'
		? (_('Peak') + ' ' + formatRate(maxVal))
		: (_('Peak') + ' ' + maxVal.toFixed(0) + ' ms');

	return {
		lineD: linePts.join(' '),
		areaD: areaD.trim(),
		peakLabel: peakLabel,
		empty: linePts.length === 0
	};
}

function createSparkSvg(iface, color) {
	var gradId = 'mw-grad-' + iface.name.replace(/[^a-zA-Z0-9_-]/g, '_');
	var sp = buildSparkPaths(iface, chartMetric);

	var defs = svgEl('defs', null, [
		svgEl('linearGradient', { id: gradId, x1: '0', y1: '0', x2: '0', y2: '1' }, [
			svgEl('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': '0.32' }),
			svgEl('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': '0.02' })
		])
	]);

	var grid1 = svgEl('line', { x1: 0, y1: 16, x2: 240, y2: 16, 'class': 'mwan4-svg-grid' });
	var grid2 = svgEl('line', { x1: 0, y1: 32, x2: 240, y2: 32, 'class': 'mwan4-svg-grid' });
	var area = svgEl('path', {
		'data-role': 'spark-area',
		d: sp.areaD || '',
		fill: 'url(#' + gradId + ')'
	});
	var line = svgEl('path', {
		'data-role': 'spark-line',
		d: sp.lineD || '',
		fill: 'none',
		stroke: color,
		'stroke-width': '1.8',
		'stroke-linecap': 'round',
		'stroke-linejoin': 'round'
	});

	var svg = svgEl('svg', {
		'class': 'mwan4-spark-svg',
		viewBox: '0 0 240 48',
		preserveAspectRatio: 'none'
	}, [defs, grid1, grid2, area, line]);

	return E('div', { 'class': 'mwan4-spark-wrap' }, [
		E('div', { 'class': 'mwan4-spark-head' }, [
			E('span', { 'class': 'mwan4-spark-title', 'data-role': 'spark-title' },
				chartMetric === 'rate' ? _('Throughput Trend') : _('Latency Trend')),
			E('span', { 'class': 'mwan4-spark-peak', 'data-role': 'spark-peak' }, sp.peakLabel)
		]),
		svg
	]);
}

function updateSparkSvg(card, iface) {
	var sp = buildSparkPaths(iface, chartMetric);
	var area = card.querySelector('[data-role="spark-area"]');
	var line = card.querySelector('[data-role="spark-line"]');
	if (area) area.setAttribute('d', sp.areaD || '');
	if (line) line.setAttribute('d', sp.lineD || '');
	setText(pick(card, 'spark-title'), chartMetric === 'rate' ? _('Throughput Trend') : _('Latency Trend'));
	setText(pick(card, 'spark-peak'), sp.peakLabel);
}

function alignDescrRows(root, tries) {
	var tables = root.querySelectorAll('table.cbi-section-table');
	var pending = false;

	for (var i = 0; i < tables.length; i++) {
		var titles = tables[i].querySelector('tr.cbi-section-table-titles:not(.cbi-section-table-filter)');
		var descr = tables[i].querySelector('tr.cbi-section-table-descr');
		if (!titles || !descr || descr.children.length === 0) continue;
		if (descr.hasAttribute('data-aligned')) continue;

		var t0 = titles.children[0].getBoundingClientRect();
		var d0 = descr.children[0].getBoundingClientRect();
		if (t0.width <= 0 || d0.width <= 0) { pending = true; continue; }

		var pads = (titles.children.length - descr.children.length) +
		           Math.round((t0.x - d0.x) / t0.width);
		if (pads < 0) pads = 0;

		for (var n = 0; n < pads; n++)
			descr.insertBefore(E('th', { 'class': 'th cbi-section-table-cell' }), descr.firstChild);

		descr.setAttribute('data-aligned', '1');
	}

	if (pending && (tries || 0) < 120)
		requestAnimationFrame(function() { alignDescrRows(root, (tries || 0) + 1); });
}

function createLogoSvg() {
	return svgEl('svg', {
		'class': 'mwan4-logo-svg',
		viewBox: '0 0 24 24',
		width: '22',
		height: '22',
		fill: 'none',
		stroke: 'currentColor',
		'stroke-width': '2',
		'stroke-linecap': 'round',
		'stroke-linejoin': 'round'
	}, [
		svgEl('circle', { cx: '5', cy: '12', r: '2.4' }),
		svgEl('circle', { cx: '19', cy: '5.5', r: '2.2' }),
		svgEl('circle', { cx: '19', cy: '12', r: '2.2' }),
		svgEl('circle', { cx: '19', cy: '18.5', r: '2.2' }),
		svgEl('path', { d: 'M7.4 11.2 C11.5 11.2, 12 5.5, 16.8 5.5' }),
		svgEl('path', { d: 'M7.4 12 L16.8 12' }),
		svgEl('path', { d: 'M7.4 12.8 C11.5 12.8, 12 18.5, 16.8 18.5' })
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('mwan4'),
			uci.load('network'),
			readStatusJson(),
			listNetdevs(),
			dumpUbusInterfaces()
		]);
	},

	recordTrend: function(statusData) {
		var list = (statusData && statusData.interfaces) ? statusData.interfaces : [];
		for (var i = 0; i < list.length; i++) {
			var iface = list[i];
			var h = trendHistory[iface.name] || (trendHistory[iface.name] = []);
			h.push({
				up: iface.state === 'UP',
				rtt: iface.state === 'UP' ? iface.rtt_ms : null,
				loss: iface.loss_rate || 0,
				rx: iface.rx_bps || 0,
				tx: iface.tx_bps || 0
			});
			while (h.length > TREND_LEN) h.shift();
		}
	},

	setPollInterval: function(secs) {
		currentPollSecs = secs;
		if (this.pollFn) {
			poll.remove(this.pollFn);
			if (secs > 0) poll.add(this.pollFn, secs);
		}
	},

	switchTopTab: function(tab) {
		activeTopTab = tab;
		if (!this.viewRoot) return;
		var monPane = document.getElementById('mwan4_pane_monitor');
		var cfgPane = document.getElementById('mwan4_pane_config');
		var btns = this.viewRoot.querySelectorAll('.mwan4-top-tab');
		for (var i = 0; i < btns.length; i++) {
			var isAct = btns[i].getAttribute('data-tab') === tab;
			btns[i].classList.toggle('active', isAct);
		}
		if (monPane) monPane.style.display = (tab === 'monitor') ? '' : 'none';
		if (cfgPane) cfgPane.style.display = (tab === 'config') ? '' : 'none';
		var metricSw = pick(this.viewRoot, 'metric-switch');
		if (metricSw) metricSw.style.display = (tab === 'monitor') ? '' : 'none';

		/* Show LuCI CBI Save/Apply footer bar only on Configuration tab */
		var actions = document.querySelector('.cbi-page-actions');
		if (actions) actions.style.display = (tab === 'config') ? '' : 'none';

		if (tab === 'config' && cfgPane) {
			alignDescrRows(cfgPane);
		}
	},

	switchChartMetric: function(metric) {
		chartMetric = metric;
		if (!this.viewRoot) return;
		var btns = this.viewRoot.querySelectorAll('.mwan4-metric-btn');
		for (var i = 0; i < btns.length; i++) {
			btns[i].classList.toggle('active', btns[i].getAttribute('data-metric') === metric);
		}
		if (this.lastStatusData) {
			var list = this.lastStatusData.interfaces || [];
			var container = document.getElementById('mwan4_cards_container');
			if (container) {
				for (var j = 0; j < list.length; j++) {
					var card = findCardByName(container, list[j].name);
					if (card) updateSparkSvg(card, list[j]);
				}
			}
		}
	},

	handleRestartService: function(ev) {
		var btn = ev && ev.currentTarget;
		if (btn) btn.disabled = true;
		ui.addNotification(null, E('p', _('Restarting MWAN4 service...')), 'info');
		return fs.exec('/etc/init.d/mwan4', ['restart']).then(function(res) {
			if (res && res.code === 0) {
				ui.addNotification(null, E('p', _('MWAN4 service restarted.')), 'info');
			} else {
				var err = (res && (res.stderr || res.stdout)) ? (res.stderr || res.stdout) : _('Unknown error');
				ui.addNotification(null, E('p', _('Failed to restart MWAN4: ') + err), 'error');
			}
		}).catch(function(e) {
			ui.addNotification(null, E('p', _('Failed to restart MWAN4: ') + (e.message || e)), 'error');
		}).finally(function() {
			if (btn) btn.disabled = false;
		});
	},

	handleShowLogs: function() {
		var pre = E('pre', { 'class': 'mwan4-log-pre' }, _('Loading logs...'));
		function loadLogs() {
			pre.textContent = _('Loading logs...');
			return fs.exec('/sbin/logread', ['-e', 'mwan4', '-l', '100']).then(function(res) {
				var text = (res && res.stdout) ? res.stdout.trim() : '';
				pre.textContent = text || _('No mwan4 log entries found.');
				pre.scrollTop = pre.scrollHeight;
			}).catch(function(e) {
				pre.textContent = _('Unable to read logs: ') + (e.message || e);
			});
		}
		ui.showModal(_('MWAN4 Service Logs'), [
			pre,
			E('div', { 'class': 'right', 'style': 'margin-top: 12px; display: flex; justify-content: flex-end; gap: 8px;' }, [
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function() { loadLogs(); }
				}, _('Refresh')),
				E('button', {
					'class': 'cbi-button cbi-button-neutral',
					'click': ui.hideModal
				}, _('Close'))
			])
		]);
		loadLogs();
	},

	renderTopBar: function(statusData, fresh) {
		var self = this;
		var hi = hashInfo(statusData);
		var ei = engineInfo(statusData);
		var pt = policyText(statusData);
		var rLevel = runLevel(fresh);
		var verText = (statusData && statusData.version) ? ('v' + statusData.version) : '';

		var pollSelect = E('select', {
			'class': 'mwan4-select-mini',
			'title': _('Refresh Interval'),
			'change': function(ev) {
				self.setPollInterval(parseInt(ev.target.value, 10) || 0);
			}
		}, [
			E('option', { value: '2', selected: currentPollSecs === 2 ? 'selected' : null }, '2s'),
			E('option', { value: '5', selected: currentPollSecs === 5 ? 'selected' : null }, '5s'),
			E('option', { value: '0', selected: currentPollSecs === 0 ? 'selected' : null }, _('Paused'))
		]);

		return E('div', { 'id': 'mwan4_header_container' }, [
			E('div', { 'class': 'mwan4-hero' }, [
				E('div', { 'class': 'mwan4-hero-main' }, [
					E('div', { 'class': 'mwan4-brand' }, [
						E('span', { 'class': 'mwan4-logo-box' }, [createLogoSvg()]),
						E('div', { 'class': 'mwan4-brand-text' }, [
							E('div', { 'class': 'mwan4-brand-row' }, [
								E('span', { 'class': 'mwan4-title' }, _('MWAN4 Load Balancing')),
								E('span', {
									'class': 'mwan4-ver-tag',
									'data-role': 'ver-tag',
									'style': verText ? '' : 'display:none'
								}, verText)
							]),
							E('span', { 'class': 'mwan4-age', 'data-role': 'age-text' }, statusAgeText(statusData))
						])
					]),
					E('div', { 'class': 'mwan4-actions' }, [
						pollSelect,
						E('button', {
							'type': 'button',
							'class': 'mwan4-btn-ghost',
							'click': function() { self.handleShowLogs(); }
						}, _('Logs')),
						E('button', {
							'type': 'button',
							'class': 'mwan4-btn-ghost',
							'click': function(ev) { self.handleRestartService(ev); }
						}, _('Restart'))
					])
				]),
				E('div', { 'class': 'mwan4-hero-pills' }, [
					E('span', { 'class': 'mwan4-pill mwan4-pill-' + rLevel, 'data-role': 'run-pill' }, [
						dot(rLevel, 'run-dot', fresh === 'fresh'),
						E('span', { 'data-role': 'run-text' }, runText(fresh))
					]),
					E('span', {
						'class': 'mwan4-pill mwan4-pill-' + ei.level,
						'data-role': 'engine-pill',
						'title': ei.title
					}, [
						dot(ei.level, 'engine-dot'),
						E('span', { 'data-role': 'engine-text' }, ei.text)
					]),
					E('span', {
						'class': 'mwan4-pill mwan4-pill-' + hi.level,
						'data-role': 'hash-pill',
						'title': hi.title
					}, [
						dot(hi.level, 'hash-dot'),
						E('span', { 'data-role': 'hash-text' }, hi.text)
					]),
					E('span', {
						'class': 'mwan4-pill',
						'data-role': 'policy-item',
						'style': pt ? '' : 'display: none'
					}, [
						E('span', { 'class': 'mwan4-pill-key' }, _('Policy')),
						E('span', { 'data-role': 'policy-text' }, pt || '')
					])
				])
			]),
			E('div', { 'class': 'mwan4-top-tabs-bar' }, [
				E('div', { 'class': 'mwan4-top-tabs' }, [
					E('button', {
						'type': 'button',
						'class': 'mwan4-top-tab' + (activeTopTab === 'monitor' ? ' active' : ''),
						'data-tab': 'monitor',
						'click': function() { self.switchTopTab('monitor'); }
					}, _('Live Monitor')),
					E('button', {
						'type': 'button',
						'class': 'mwan4-top-tab' + (activeTopTab === 'config' ? ' active' : ''),
						'data-tab': 'config',
						'click': function() { self.switchTopTab('config'); }
					}, _('Configuration'))
				]),
				E('div', { 'class': 'mwan4-metric-switch', 'data-role': 'metric-switch' }, [
					E('button', {
						'type': 'button',
						'class': 'mwan4-metric-btn' + (chartMetric === 'rtt' ? ' active' : ''),
						'data-metric': 'rtt',
						'click': function() { self.switchChartMetric('rtt'); }
					}, _('Latency')),
					E('button', {
						'type': 'button',
						'class': 'mwan4-metric-btn' + (chartMetric === 'rate' ? ' active' : ''),
						'data-metric': 'rate',
						'click': function() { self.switchChartMetric('rate'); }
					}, _('Throughput'))
				])
			])
		]);
	},

	renderKpiAndBalance: function(statusData) {
		var ws = wanSummary(statusData);
		var ri = routeInfo(statusData);
		var wm = statusData ? weightModeLabel(statusData.weight_mode) : '';

		return E('div', { 'id': 'mwan4_kpi_section' }, [
			E('div', { 'class': 'mwan4-summary' }, [
				E('div', { 'class': 'mwan4-tile' }, [
					E('span', { 'class': 'mwan4-tile-key' }, _('Online WANs')),
					E('span', { 'class': 'mwan4-tile-val' }, [
						dot(ws.level, 'wan-dot'),
						E('span', { 'data-role': 'wan-text' }, ws.text)
					]),
					E('span', { 'class': 'mwan4-tile-sub', 'data-role': 'wan-sub' }, ws.sub)
				]),
				E('div', { 'class': 'mwan4-tile' }, [
					E('span', { 'class': 'mwan4-tile-key' }, _('Aggregate Downlink')),
					E('span', { 'class': 'mwan4-tile-val mwan4-mono mwan4-rx-accent', 'data-role': 'agg-rx' },
						'\u2193 ' + formatRate(ws.rx)),
					E('span', { 'class': 'mwan4-tile-sub mwan4-mono', 'data-role': 'peak-rx' },
						_('Peak') + ' ' + formatRate(peakRxBps))
				]),
				E('div', { 'class': 'mwan4-tile' }, [
					E('span', { 'class': 'mwan4-tile-key' }, _('Aggregate Uplink')),
					E('span', { 'class': 'mwan4-tile-val mwan4-mono mwan4-tx-accent', 'data-role': 'agg-tx' },
						'\u2191 ' + formatRate(ws.tx)),
					E('span', { 'class': 'mwan4-tile-sub mwan4-mono', 'data-role': 'peak-tx' },
						_('Peak') + ' ' + formatRate(peakTxBps))
				]),
				E('div', { 'class': 'mwan4-tile mwan4-tile-route' }, [
					E('span', { 'class': 'mwan4-tile-key' }, _('Active Route')),
					E('span', { 'class': 'mwan4-tile-val mwan4-tile-val-sm', 'title': ri.title, 'data-role': 'route-wrap' }, [
						dot(ri.level, 'route-dot'),
						E('span', { 'data-role': 'route-text' }, ri.text)
					]),
					E('span', { 'class': 'mwan4-tile-sub', 'data-role': 'wmode-text' }, wm)
				])
			]),
			this.renderBalancePanel(statusData)
		]);
	},

	renderBalancePanel: function(statusData) {
		var panel = E('div', { 'id': 'mwan4_balance_panel', 'class': 'mwan4-balance-panel' });
		this.fillBalancePanel(panel, statusData);
		return panel;
	},

	fillBalancePanel: function(panel, statusData) {
		var list = (statusData && statusData.interfaces) ? statusData.interfaces : [];
		while (panel.firstChild) panel.removeChild(panel.firstChild);

		if (list.length < 2 && !(statusData && statusData.nft && statusData.nft.active)) {
			panel.style.display = 'none';
			return;
		}
		panel.style.display = '';

		var totalBps = 0, totalWeight = 0;
		var items = [];
		for (var i = 0; i < list.length; i++) {
			var iface = list[i];
			var bps = (iface.rx_bps || 0) + (iface.tx_bps || 0);
			var w = (iface.state === 'UP' && !iface.degraded) ? (iface.effective_weight || iface.weight || 1) : 0;
			totalBps += bps;
			totalWeight += w;
			items.push({
				name: iface.name,
				color: wanColor(i),
				bps: bps,
				weight: w,
				up: iface.state === 'UP'
			});
		}

		var hasTraffic = totalBps >= 8000; /* >= 8 Kbps */
		var targetText = totalWeight > 0
			? (_('Target Ratio') + ': ' + items.filter(function(x) { return x.weight > 0; }).map(function(x) {
				return x.name + ' ' + Math.round(x.weight / totalWeight * 100) + '%';
			}).join(' · '))
			: '';

		var barSegs = [];
		var legendItems = [];
		for (var j = 0; j < items.length; j++) {
			var it = items[j];
			var sharePct = hasTraffic
				? (it.bps / totalBps * 100)
				: (totalWeight > 0 ? (it.weight / totalWeight * 100) : (100 / Math.max(1, items.length)));
			if (sharePct > 0.2) {
				barSegs.push(E('div', {
					'class': 'mwan4-bal-seg' + (hasTraffic ? '' : ' idle'),
					'style': 'width:' + sharePct.toFixed(2) + '%; background:' + it.color + ';',
					'title': it.name + ': ' + sharePct.toFixed(1) + '% (' + formatRate(it.bps) + ')'
				}));
			}
			legendItems.push(E('span', { 'class': 'mwan4-bal-legend-item' }, [
				E('i', { 'class': 'mwan4-swatch', 'style': 'background:' + it.color }),
				E('b', {}, it.name),
				E('span', { 'class': 'mwan4-mono' },
					hasTraffic ? (sharePct.toFixed(1) + '%') : _('Idle')),
				E('span', { 'class': 'mwan4-bal-rate mwan4-mono' }, '(' + formatRate(it.bps) + ')')
			]));
		}

		panel.appendChild(E('div', { 'class': 'mwan4-bal-head' }, [
			E('span', { 'class': 'mwan4-bal-title' }, [
				_('Live Traffic Distribution'),
				E('span', { 'class': 'mwan4-bal-total mwan4-mono' }, ' · ' + formatRate(totalBps))
			]),
			E('span', { 'class': 'mwan4-bal-target' }, targetText)
		]));
		panel.appendChild(E('div', { 'class': 'mwan4-bal-track' }, barSegs));
		panel.appendChild(E('div', { 'class': 'mwan4-bal-legend' }, legendItems));

		var nf = statusData && statusData.nft;
		if (nf && nf.available) {
			panel.appendChild(E('div', { 'class': 'mwan4-kmod-strip' }, [
				E('span', { 'class': 'mwan4-kmod-badge ' + (nf.active ? 'ok' : 'muted') },
					_('nftables Engine') + ' · ' + (nf.active ? _('Active') : _('Standby'))),
				E('span', { 'class': 'mwan4-kmod-kv' }, [_('Table') + ': ', E('b', { 'class': 'mwan4-mono' }, nf.table || 'inet mwan4')]),
				E('span', { 'class': 'mwan4-kmod-kv' }, [_('Dispatch') + ': ', E('b', {}, nftBalanceModeLabel(nf.balance_mode))]),
				E('span', { 'class': 'mwan4-kmod-kv' }, [_('IPv4 Slots') + ': ', E('b', { 'class': 'mwan4-mono' }, String(nf.v4_slots || 0))]),
				E('span', { 'class': 'mwan4-kmod-kv' }, [_('IPv6 Slots') + ': ', E('b', { 'class': 'mwan4-mono' }, String(nf.v6_slots || 0))])
			]));
		}
	},

	renderCard: function(iface, fresh, index) {
		var up = iface.state === 'UP';
		var sLevel = stateLevel(iface);
		var loss = iface.loss_rate || 0;
		var lLevel = lossLevel(loss);
		var trust = fresh || 'fresh';
		var alert = cardAlert(iface, trust);
		var hasLoad = up && iface.load_pct !== undefined && iface.load_pct !== null;
		var loadPct = hasLoad ? Math.min(100, Math.max(0, iface.load_pct)) : 0;
		var ldLevel = loadLevel(loadPct);
		var accent = wanColor(index || 0);
		var devText = (iface.device && iface.device !== iface.name) ? iface.device : '';

		return E('div', {
			'class': cardClass(iface, trust),
			'data-iface': iface.name
		}, [
			E('div', { 'class': 'mwan4-card-head' }, [
				E('div', { 'class': 'mwan4-card-id' }, [
					E('i', { 'class': 'mwan4-swatch-lg', 'style': 'background:' + accent }),
					E('span', { 'class': 'mwan4-card-title' }, iface.name),
					E('span', {
						'class': 'mwan4-proto-tag mwan4-mono',
						'data-role': 'dev',
						'style': devText ? '' : 'display:none'
					}, devText),
					E('span', { 'class': 'mwan4-card-ip', 'data-role': 'ip' }, iface.ip ? iface.ip : _('(No IP)'))
				]),
				E('span', { 'class': 'mwan4-pill mwan4-pill-' + sLevel, 'data-role': 'state-pill' }, [
					dot(sLevel, 'state-dot', up && !iface.degraded),
					E('span', { 'data-role': 'state-text' }, stateText(iface))
				])
			]),
			E('div', {
				'class': 'mwan4-card-alert',
				'data-role': 'alert',
				'style': alert ? '' : 'display: none'
			}, alert),
			E('div', { 'class': 'mwan4-stats-grid' }, [
				E('div', { 'class': 'mwan4-stat-item' }, [
					E('span', { 'class': 'mwan4-stat-label' }, _('RTT')),
					E('span', { 'class': 'mwan4-stat-val' }, [
						dot(up ? rttLevel(iface.rtt_ms) : 'muted', 'rtt-dot'),
						E('span', { 'data-role': 'rtt' }, rttText(iface))
					])
				]),
				E('div', { 'class': 'mwan4-stat-item' }, [
					E('span', { 'class': 'mwan4-stat-label' }, _('Jitter')),
					E('span', { 'class': 'mwan4-stat-val' }, [
						E('span', { 'data-role': 'jitter' }, jitterText(iface))
					])
				]),
				E('div', { 'class': 'mwan4-stat-item' }, [
					E('span', { 'class': 'mwan4-stat-label' }, _('Gateway')),
					E('span', { 'class': 'mwan4-stat-val mwan4-mono' }, [
						E('span', { 'data-role': 'gw' }, iface.gateway)
					])
				]),
				E('div', { 'class': 'mwan4-stat-item' }, [
					E('span', { 'class': 'mwan4-stat-label' }, _('Weight')),
					E('span', { 'class': 'mwan4-stat-val' }, [
						E('span', { 'data-role': 'pw' }, pwText(iface))
					])
				])
			]),
			E('div', { 'class': 'mwan4-rate-box' }, [
				E('div', { 'class': 'mwan4-rate-row' }, [
					E('span', { 'class': 'mwan4-rate-pair mwan4-mono' }, [
						E('span', { 'class': 'mwan4-rx-accent', 'data-role': 'rate-rx' }, '\u2193 ' + rateValue(iface, 'rx_bps')),
						E('span', { 'class': 'mwan4-rate-sep' }, '/'),
						E('span', { 'class': 'mwan4-tx-accent', 'data-role': 'rate-tx' }, '\u2191 ' + rateValue(iface, 'tx_bps'))
					]),
					E('span', {
						'class': 'mwan4-load-tag ' + (iface.load_pressure ? 'warn' : ''),
						'data-role': 'load-badge',
						'style': hasLoad ? '' : 'display: none'
					}, loadBadgeText(iface))
				]),
				E('div', {
					'class': 'mwan4-meter mwan4-meter-load',
					'data-role': 'load-wrap',
					'style': hasLoad ? '' : 'display: none'
				}, [
					E('i', {
						'class': 'mwan4-meter-fill ' + ldLevel,
						'data-role': 'load-fill',
						'style': 'width: ' + loadPct + '%;'
					})
				])
			]),
			createSparkSvg(iface, accent),
			E('div', { 'class': 'mwan4-card-footer' }, [
				E('div', { 'class': 'mwan4-loss-inline' }, [
					E('span', { 'class': 'mwan4-loss-label' }, _('Loss')),
					dot(lLevel, 'loss-dot'),
					E('b', { 'class': 'mwan4-loss-val', 'data-role': 'loss' }, lossText(iface)),
					E('div', { 'class': 'mwan4-meter mwan4-meter-sm' }, [
						E('i', {
							'class': 'mwan4-meter-fill ' + lLevel,
							'data-role': 'meter',
							'style': 'width: ' + Math.min(100, Math.max(0, loss)) + '%;'
						})
					])
				]),
				E('div', { 'class': 'mwan4-counters' }, [
					E('span', { 'data-role': 'succ' }, succText(iface)),
					E('span', { 'class': 'mwan4-counters-sep' }, '·'),
					E('span', { 'data-role': 'to' }, toText(iface))
				])
			])
		]);
	},

	cardsContainer: function(statusData, fresh) {
		var container = E('div', { 'id': 'mwan4_cards_container', 'class': 'mwan4-cards-grid' });
		var list = (statusData && statusData.interfaces) ? statusData.interfaces : [];

		if (list.length === 0) {
			container.appendChild(E('div', { 'class': 'mwan4-empty' },
				_('No metrics available. Check that the MWAN4 service is running.')
			));
		} else {
			for (var i = 0; i < list.length; i++) {
				container.appendChild(this.renderCard(list[i], fresh, i));
			}
		}

		container.setAttribute('data-sig', list.map(function(iface) {
			return iface.name;
		}).join(','));

		return container;
	},

	updateCard: function(card, iface, fresh) {
		var up = iface.state === 'UP';
		var sLevel = stateLevel(iface);
		var loss = iface.loss_rate || 0;
		var lLevel = lossLevel(loss);
		var hasLoad = up && iface.load_pct !== undefined && iface.load_pct !== null;
		var loadPct = hasLoad ? Math.min(100, Math.max(0, iface.load_pct)) : 0;

		var devEl = pick(card, 'dev');
		if (devEl) {
			var devText = (iface.device && iface.device !== iface.name) ? iface.device : '';
			setText(devEl, devText);
			devEl.style.display = devText ? '' : 'none';
		}
		setText(pick(card, 'ip'), iface.ip ? iface.ip : _('(No IP)'));
		setText(pick(card, 'state-text'), stateText(iface));
		setCls(pick(card, 'state-dot'), 'mwan4-dot ' + sLevel + (up && !iface.degraded ? ' mwan4-pulse' : ''));
		setCls(pick(card, 'state-pill'), 'mwan4-pill mwan4-pill-' + sLevel);

		var alert = cardAlert(iface, fresh);
		var alertEl = pick(card, 'alert');
		if (alertEl) {
			setText(alertEl, alert);
			var display = alert ? '' : 'none';
			if (alertEl.style.display !== display) alertEl.style.display = display;
		}
		setCls(card, cardClass(iface, fresh));

		setText(pick(card, 'rtt'), rttText(iface));
		setCls(pick(card, 'rtt-dot'), 'mwan4-dot ' + (up ? rttLevel(iface.rtt_ms) : 'muted'));
		setText(pick(card, 'jitter'), jitterText(iface));
		setText(pick(card, 'gw'), iface.gateway);
		setText(pick(card, 'pw'), pwText(iface));

		setText(pick(card, 'rate-rx'), '\u2193 ' + rateValue(iface, 'rx_bps'));
		setText(pick(card, 'rate-tx'), '\u2191 ' + rateValue(iface, 'tx_bps'));

		var loadBadge = pick(card, 'load-badge');
		if (loadBadge) {
			setText(loadBadge, loadBadgeText(iface));
			setCls(loadBadge, 'mwan4-load-tag ' + (iface.load_pressure ? 'warn' : ''));
			loadBadge.style.display = hasLoad ? '' : 'none';
		}
		var loadWrap = pick(card, 'load-wrap');
		if (loadWrap) loadWrap.style.display = hasLoad ? '' : 'none';
		setCls(pick(card, 'load-fill'), 'mwan4-meter-fill ' + loadLevel(loadPct));
		setW(pick(card, 'load-fill'), loadPct + '%');

		updateSparkSvg(card, iface);

		setText(pick(card, 'loss'), lossText(iface));
		setCls(pick(card, 'loss-dot'), 'mwan4-dot ' + lLevel);
		setCls(pick(card, 'meter'), 'mwan4-meter-fill ' + lLevel);
		setW(pick(card, 'meter'), Math.min(100, Math.max(0, loss)) + '%');

		setText(pick(card, 'succ'), succText(iface));
		setText(pick(card, 'to'), toText(iface));
	},

	applyStatus: function(statusData) {
		this.lastStatusData = statusData;
		this.recordTrend(statusData);
		var fresh = computeFreshness(statusData);
		var rLevel = runLevel(fresh);
		var ws = wanSummary(statusData);
		var header = document.getElementById('mwan4_header_container');
		if (header) {
			var verEl = pick(header, 'ver-tag');
			if (verEl) {
				var verText = (statusData && statusData.version) ? ('v' + statusData.version) : '';
				setText(verEl, verText);
				verEl.style.display = verText ? '' : 'none';
			}
			setText(pick(header, 'run-text'), runText(fresh));
			setCls(pick(header, 'run-dot'), 'mwan4-dot ' + rLevel + (fresh === 'fresh' ? ' mwan4-pulse' : ''));
			setCls(pick(header, 'run-pill'), 'mwan4-pill mwan4-pill-' + rLevel);

			var ei = engineInfo(statusData);
			setText(pick(header, 'engine-text'), ei.text);
			setCls(pick(header, 'engine-dot'), 'mwan4-dot ' + ei.level);
			setCls(pick(header, 'engine-pill'), 'mwan4-pill mwan4-pill-' + ei.level);
			setTitle(pick(header, 'engine-pill'), ei.title);

			setText(pick(header, 'age-text'), statusAgeText(statusData));

			var pt = policyText(statusData);
			var policyItem = pick(header, 'policy-item');
			if (policyItem) policyItem.style.display = pt ? '' : 'none';
			setText(pick(header, 'policy-text'), pt || '');

			var hi = hashInfo(statusData);
			setText(pick(header, 'hash-text'), hi.text);
			setCls(pick(header, 'hash-dot'), 'mwan4-dot ' + hi.level);
			setCls(pick(header, 'hash-pill'), 'mwan4-pill mwan4-pill-' + hi.level);
			setTitle(pick(header, 'hash-pill'), hi.title);
		}

		var kpi = document.getElementById('mwan4_kpi_section');
		if (kpi) {
			var ri = routeInfo(statusData);
			setText(pick(kpi, 'wan-text'), ws.text);
			setCls(pick(kpi, 'wan-dot'), 'mwan4-dot ' + ws.level);
			setText(pick(kpi, 'wan-sub'), ws.sub);
			setText(pick(kpi, 'agg-rx'), '\u2193 ' + formatRate(ws.rx));
			setText(pick(kpi, 'peak-rx'), _('Peak') + ' ' + formatRate(peakRxBps));
			setText(pick(kpi, 'agg-tx'), '\u2191 ' + formatRate(ws.tx));
			setText(pick(kpi, 'peak-tx'), _('Peak') + ' ' + formatRate(peakTxBps));
			setText(pick(kpi, 'route-text'), ri.text);
			setCls(pick(kpi, 'route-dot'), 'mwan4-dot ' + ri.level);
			setTitle(pick(kpi, 'route-wrap'), ri.title);
			setText(pick(kpi, 'wmode-text'), statusData ? weightModeLabel(statusData.weight_mode) : '');
		}

		var balPanel = document.getElementById('mwan4_balance_panel');
		if (balPanel) {
			this.fillBalancePanel(balPanel, statusData);
		}

		var container = document.getElementById('mwan4_cards_container');
		if (!container || !container.parentNode) return;

		var list = (statusData && statusData.interfaces) ? statusData.interfaces : [];
		var sig = list.map(function(iface) { return iface.name; }).join(',');

		if (container.getAttribute('data-sig') !== sig) {
			container.parentNode.replaceChild(this.cardsContainer(statusData, fresh), container);
			return;
		}

		for (var i = 0; i < list.length; i++) {
			var card = findCardByName(container, list[i].name);
			if (card) this.updateCard(card, list[i], fresh);
		}
	},

	updateDashboard: function() {
		if (this.viewRoot && this.viewRoot.isConnected) {
			this.pollMisses = 0;
		} else if (++this.pollMisses >= 3) {
			poll.remove(this.pollFn);
			return Promise.resolve();
		} else {
			return Promise.resolve();
		}

		var self = this;
		return readStatusJson().then(function(statusData) {
			self.applyStatus(statusData);
		});
	},

	validateCrossFields: function() {
		var checkInt = parseFloat(uci.get('mwan4', 'global', 'check_interval_ms') || '1000');
		var timeout = parseFloat(uci.get('mwan4', 'global', 'probe_timeout_ms') || '800');
		if (!isFinite(checkInt) || checkInt < 1 || checkInt > 3600000) {
			return _('Probe Interval (ms) must be between 1 and 3600000.');
		}
		if (!isFinite(timeout) || timeout < 1) {
			return _('Probe Timeout (ms) must be greater than 0.');
		}
		if (timeout > checkInt) {
			return _('Probe Timeout (ms) must not exceed Probe Interval (ms).');
		}

		var failDown = parseInt(uci.get('mwan4', 'global', 'consecutive_fail_down') || '4', 10);
		var recovCnt = parseInt(uci.get('mwan4', 'global', 'recovery_success_count') || '3', 10);
		var rttFail = parseInt(uci.get('mwan4', 'global', 'rtt_fail_count') || '3', 10);
		var maxRtt = parseFloat(uci.get('mwan4', 'global', 'max_rtt_ms') || '1500');
		if (!isFinite(failDown) || failDown < 1)
			return _('Failure Threshold must be at least 1.');
		if (!isFinite(recovCnt) || recovCnt < 1)
			return _('Recovery Threshold must be at least 1.');
		if (!isFinite(rttFail) || rttFail < 1)
			return _('RTT Fail Count must be at least 1.');
		if (!isFinite(maxRtt) || maxRtt <= 0)
			return _('Max RTT (ms) must be greater than 0.');

		var lossDown = parseFloat(uci.get('mwan4', 'global', 'loss_threshold_down') || '0.5');
		var degLoss = parseFloat(uci.get('mwan4', 'global', 'degrade_loss_threshold') || '0');
		var degHyst = parseFloat(uci.get('mwan4', 'global', 'degrade_hysteresis') || '0.1');
		if (!isFinite(lossDown) || lossDown < 0 || lossDown > 1) {
			return _('DOWN Loss Threshold must be within 0.0 ~ 1.0.');
		}
		if (!isFinite(degLoss) || degLoss < 0 || degLoss > 1) {
			return _('Degrade Loss Threshold must be within 0.0 ~ 1.0.');
		}
		if (!isFinite(degHyst) || degHyst < 0 || degHyst > 1) {
			return _('Degrade Hysteresis must be within 0.0 ~ 1.0.');
		}
		if (degLoss > 0 && degLoss >= lossDown) {
			return _('Degrade Loss Threshold must be less than DOWN Loss Threshold.');
		}
		if (degLoss > 0 && degHyst >= degLoss) {
			return _('Degrade Hysteresis must be less than Degrade Loss Threshold.');
		}

		var loadTarget = parseFloat(uci.get('mwan4', 'global', 'load_target_ratio') || '0.80');
		var loadRecov = parseFloat(uci.get('mwan4', 'global', 'load_recover_ratio') || '0.60');
		if (!isFinite(loadTarget) || loadTarget <= 0 || loadTarget > 1) {
			return _('Load Target Ratio must be within 0.01 ~ 1.0.');
		}
		if (!isFinite(loadRecov) || loadRecov < 0 || loadRecov > 1) {
			return _('Load Recover Ratio must be within 0.0 ~ 1.0.');
		}
		if (loadRecov >= loadTarget) {
			return _('Load Recover Ratio must be less than Load Target Ratio.');
		}

		var minRatio = parseFloat(uci.get('mwan4', 'global', 'dynamic_weight_min_ratio') || '0.25');
		if (!isFinite(minRatio) || minRatio < 0.05 || minRatio > 1.0) {
			return _('Min Weight Ratio must be within 0.05 ~ 1.0.');
		}

		var loadAware = uci.get('mwan4', 'global', 'load_aware') === '1';
		var ifaces = uci.sections('mwan4', 'interface').filter(function(sec) {
			return sec.enabled !== '0';
		});
		if (ifaces.length === 0) {
			return _('At least one enabled WAN interface is required.');
		}
		var withCap = 0;
		var seenIfaces = {};
		var ipv4PortRe = /^(\d{1,3}\.){3}\d{1,3}:\d{1,5}$/;
		for (var i = 0; i < ifaces.length; i++) {
			var ifaceName = String(ifaces[i].name || ifaces[i]['.name'] || '').trim();
			if (!ifaceName) {
				return _('Interface name cannot be empty.');
			}
			if (ifaceName.length > 15 || !/^[a-zA-Z0-9_.-]+$/.test(ifaceName)) {
				return _('Interface name "%s" must be 1~15 characters (letters, digits, _, -, .).').format(ifaceName);
			}
			if (seenIfaces[ifaceName]) {
				return _('Duplicate WAN interface name: %s').format(ifaceName);
			}
			seenIfaces[ifaceName] = true;

			var rawTargets = ifaces[i].probe_targets;
			var targets = Array.isArray(rawTargets) ? rawTargets : (rawTargets ? [rawTargets] : []);
			for (var t = 0; t < targets.length; t++) {
				var rawT = String(targets[t] || '').trim();
				if (!rawT) continue;
				if (!ipv4PortRe.test(rawT)) {
					return _('Probe target "%s" must be an IPv4:port address (e.g. 223.5.5.5:53).').format(rawT);
				}
				var parts = rawT.split(':');
				var octets = parts[0].split('.');
				var badOctet = octets.some(function(oct) {
					var n = parseInt(oct, 10);
					return !isFinite(n) || n < 0 || n > 255;
				});
				var port = parseInt(parts[1], 10);
				if (badOctet) {
					return _('Probe target "%s" must be an IPv4:port address (e.g. 223.5.5.5:53).').format(rawT);
				}
				if (!isFinite(port) || port < 1 || port > 65535) {
					return _('Probe target "%s" has an invalid port (1~65535).').format(rawT);
				}
			}

			var cap = ifaces[i].max_mbps;
			if (cap !== undefined && cap !== null && String(cap).trim() !== '') {
				var v = parseFloat(cap);
				if (!isFinite(v) || v <= 0) {
					return _('Bandwidth (Mbps) must be a positive number.');
				}
				withCap++;
			}
		}
		if (loadAware && withCap !== ifaces.length) {
			return _('Load-aware Shifting requires Bandwidth (Mbps) on every enabled WAN interface.');
		}
		if (withCap > 0 && withCap !== ifaces.length) {
			return _('Either set Bandwidth (Mbps) on every enabled WAN interface or leave all blank.');
		}

		var policies = uci.sections('mwan4', 'policy');
		var prioCount = 0;
		var seenPrio = {};
		var seenPolName = {};
		for (var p = 0; p < policies.length; p++) {
			var pol = policies[p];
			var pName = String(pol.name || pol['.name'] || '').trim();
			if (!pName)
				return _('Policy name cannot be empty.');
			if (seenPolName[pName])
				return _('Duplicate policy name: %s').format(pName);
			seenPolName[pName] = true;
			var pIface = String(pol.interface || '').trim();
			if (!pIface || !seenIfaces[pIface]) {
				return _('Policy "%s" targets unknown or disabled WAN interface "%s".').format(pName, pIface || '-');
			}
			if (pol.priority !== undefined && pol.priority !== null && String(pol.priority).trim() !== '') {
				var prio = parseInt(pol.priority, 10);
				if (!isFinite(prio) || prio < 9000 || prio > 9063) {
					return _('Policy "%s" priority must be between 9000 and 9063.').format(pName);
				}
				if (seenPrio[prio]) {
					return _('Duplicate policy priority: %d').format(prio);
				}
				seenPrio[prio] = true;
				prioCount++;
			}
		}
		if (prioCount > 0 && prioCount !== policies.length) {
			return _('Either set Priority on every policy or leave all blank.');
		}
		return null;
	},

	render: function(data) {
		var statusData = data[2];
		var netdevs = data[3] || [];
		var ubusIfaces = data[4] || [];
		var ifaceChoices = buildInterfaceChoices(netdevs, ubusIfaces);
		var m, s, o;

		/* 重置单页视图级状态，避免切换菜单返回后残留旧时间戳/旧接口历史 */
		lastSeenUpdatedAt = null;
		lastSeenLocalMs = null;
		peakRxBps = 0;
		peakTxBps = 0;
		trendHistory = {};

		var styleNode = E('style', {}, `
			.mwan4-view {
				--mw-fg: #0f172a;
				--mw-muted: #64748b;
				--mw-line: rgba(15, 23, 42, 0.08);
				--mw-line-strong: rgba(15, 23, 42, 0.15);
				--mw-surface: rgba(255, 255, 255, 0.85);
				--mw-surface-2: rgba(15, 23, 42, 0.035);
				--mw-surface-3: rgba(15, 23, 42, 0.06);
				--mw-track: rgba(15, 23, 42, 0.08);
				--mw-ok: #10b981;
				--mw-ok-bg: rgba(16, 185, 129, 0.13);
				--mw-warn: #f59e0b;
				--mw-warn-bg: rgba(245, 158, 11, 0.14);
				--mw-bad: #ef4444;
				--mw-bad-bg: rgba(239, 68, 68, 0.13);
				--mw-info: #2563eb;
				--mw-info-bg: rgba(37, 99, 235, 0.12);
				--mw-rx: #0284c7;
				--mw-tx: #7c3aed;
				--mw-accent: #2563eb;
				--mw-radius: 12px;
				--mw-shadow: 0 1px 3px rgba(15, 23, 42, 0.05), 0 1px 2px rgba(15, 23, 42, 0.03);
				--mw-shadow-hover: 0 10px 26px rgba(15, 23, 42, 0.08);
			}

			@media (prefers-color-scheme: dark) {
				.mwan4-view {
					--mw-fg: #f1f5f9;
					--mw-muted: #94a3b8;
					--mw-line: rgba(255, 255, 255, 0.09);
					--mw-line-strong: rgba(255, 255, 255, 0.16);
					--mw-surface: rgba(30, 41, 59, 0.55);
					--mw-surface-2: rgba(255, 255, 255, 0.045);
					--mw-surface-3: rgba(255, 255, 255, 0.08);
					--mw-track: rgba(255, 255, 255, 0.10);
					--mw-ok: #34d399;
					--mw-ok-bg: rgba(52, 211, 153, 0.16);
					--mw-warn: #fbbf24;
					--mw-warn-bg: rgba(251, 191, 36, 0.16);
					--mw-bad: #f87171;
					--mw-bad-bg: rgba(248, 113, 113, 0.16);
					--mw-info: #60a5fa;
					--mw-info-bg: rgba(96, 165, 250, 0.16);
					--mw-rx: #38bdf8;
					--mw-tx: #a78bfa;
					--mw-accent: #60a5fa;
					--mw-shadow: 0 2px 6px rgba(0, 0, 0, 0.28);
					--mw-shadow-hover: 0 10px 26px rgba(0, 0, 0, 0.42);
				}
			}

			html[data-darkmode="true"] .mwan4-view,
			html[data-theme="dark"] .mwan4-view,
			body.dark .mwan4-view,
			.dark .mwan4-view {
				--mw-fg: #f1f5f9 !important;
				--mw-muted: #94a3b8 !important;
				--mw-line: rgba(255, 255, 255, 0.09) !important;
				--mw-line-strong: rgba(255, 255, 255, 0.16) !important;
				--mw-surface: rgba(30, 41, 59, 0.55) !important;
				--mw-surface-2: rgba(255, 255, 255, 0.045) !important;
				--mw-surface-3: rgba(255, 255, 255, 0.08) !important;
				--mw-track: rgba(255, 255, 255, 0.10) !important;
				--mw-ok: #34d399 !important;
				--mw-ok-bg: rgba(52, 211, 153, 0.16) !important;
				--mw-warn: #fbbf24 !important;
				--mw-warn-bg: rgba(251, 191, 36, 0.16) !important;
				--mw-bad: #f87171 !important;
				--mw-bad-bg: rgba(248, 113, 113, 0.16) !important;
				--mw-info: #60a5fa !important;
				--mw-info-bg: rgba(96, 165, 250, 0.16) !important;
				--mw-rx: #38bdf8 !important;
				--mw-tx: #a78bfa !important;
				--mw-accent: #60a5fa !important;
				--mw-shadow: 0 2px 6px rgba(0, 0, 0, 0.28) !important;
				--mw-shadow-hover: 0 10px 26px rgba(0, 0, 0, 0.42) !important;
			}

			@keyframes mwan4-pulse-ring {
				0%   { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.48); }
				70%  { box-shadow: 0 0 0 6px rgba(16, 185, 129, 0); }
				100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
			}

			.mwan4-dot {
				display: inline-block;
				width: 7px;
				height: 7px;
				border-radius: 50%;
				background: var(--mw-muted);
				flex: 0 0 auto;
			}
			.mwan4-dot.ok    { background: var(--mw-ok); box-shadow: 0 0 0 2px var(--mw-ok-bg); }
			.mwan4-dot.ok.mwan4-pulse { animation: mwan4-pulse-ring 2.2s infinite; }
			.mwan4-dot.warn  { background: var(--mw-warn); box-shadow: 0 0 0 2px var(--mw-warn-bg); }
			.mwan4-dot.bad   { background: var(--mw-bad); box-shadow: 0 0 0 2px var(--mw-bad-bg); }
			.mwan4-dot.info  { background: var(--mw-info); box-shadow: 0 0 0 2px var(--mw-info-bg); }
			.mwan4-dot.muted { background: var(--mw-muted); opacity: .55; }

			.mwan4-swatch {
				display: inline-block;
				width: 8px;
				height: 8px;
				border-radius: 2px;
				flex: 0 0 auto;
			}
			.mwan4-swatch-lg {
				display: inline-block;
				width: 10px;
				height: 10px;
				border-radius: 3px;
				flex: 0 0 auto;
			}

			.mwan4-rx-accent { color: var(--mw-rx) !important; }
			.mwan4-tx-accent { color: var(--mw-tx) !important; }

			.mwan4-pill {
				display: inline-flex;
				align-items: center;
				gap: 6px;
				padding: 3px 10px;
				border-radius: 999px;
				font-size: 12px;
				font-weight: 600;
				color: var(--mw-fg);
				background: var(--mw-surface-2);
				border: 1px solid var(--mw-line);
				white-space: nowrap;
				line-height: 1.45;
			}
			.mwan4-pill-ok   { background: var(--mw-ok-bg); border-color: transparent; color: var(--mw-ok); }
			.mwan4-pill-warn { background: var(--mw-warn-bg); border-color: transparent; color: var(--mw-warn); }
			.mwan4-pill-bad  { background: var(--mw-bad-bg); border-color: transparent; color: var(--mw-bad); }
			.mwan4-pill-info { background: var(--mw-info-bg); border-color: transparent; color: var(--mw-info); }
			.mwan4-pill-key  { color: var(--mw-muted); font-weight: 500; }

			/* ---- Hero Header ---- */
			.mwan4-hero {
				padding: 14px 18px;
				margin-bottom: 12px;
				background: var(--mw-surface);
				border: 1px solid var(--mw-line);
				border-radius: var(--mw-radius);
				box-shadow: var(--mw-shadow);
				backdrop-filter: blur(8px);
			}
			.mwan4-hero-main {
				display: flex;
				justify-content: space-between;
				align-items: center;
				flex-wrap: wrap;
				gap: 10px 16px;
				margin-bottom: 10px;
			}
			.mwan4-brand {
				display: flex;
				align-items: center;
				gap: 12px;
				min-width: 0;
			}
			.mwan4-logo-box {
				display: inline-flex;
				align-items: center;
				justify-content: center;
				width: 38px;
				height: 38px;
				border-radius: 10px;
				background: var(--mw-info-bg);
				color: var(--mw-info);
				flex: 0 0 auto;
			}
			.mwan4-brand-text {
				display: flex;
				flex-direction: column;
				gap: 1px;
				min-width: 0;
			}
			.mwan4-brand-row {
				display: flex;
				align-items: center;
				gap: 8px;
			}
			.mwan4-title {
				font-size: 16.5px;
				font-weight: 700;
				letter-spacing: -.01em;
				color: var(--mw-fg);
			}
			.mwan4-ver-tag {
				font-size: 11px;
				font-weight: 600;
				padding: 1px 6px;
				border-radius: 5px;
				background: var(--mw-surface-3);
				color: var(--mw-muted);
				font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
			}
			.mwan4-age {
				font-size: 11.5px;
				color: var(--mw-muted);
				font-variant-numeric: tabular-nums;
			}
			.mwan4-hero-pills {
				display: flex;
				align-items: center;
				flex-wrap: wrap;
				gap: 7px;
			}
			.mwan4-actions {
				display: flex;
				align-items: center;
				gap: 7px;
				flex-wrap: wrap;
			}
			.mwan4-select-mini,
			.mwan4-btn-ghost {
				height: 29px !important;
				padding: 0 10px !important;
				font-size: 12px !important;
				font-weight: 600 !important;
				border-radius: 7px !important;
				border: 1px solid var(--mw-line-strong) !important;
				background: var(--mw-surface-2) !important;
				color: var(--mw-fg) !important;
				cursor: pointer;
				line-height: 1 !important;
				transition: background .15s ease, border-color .15s ease;
			}
			.mwan4-select-mini {
				width: auto !important;
				min-width: 60px !important;
			}
			.mwan4-btn-ghost:hover {
				background: var(--mw-surface-3) !important;
				border-color: var(--mw-accent) !important;
			}
			.mwan4-btn-ghost:disabled {
				opacity: .55;
				cursor: wait;
			}

			/* ---- Top Tab Switcher ---- */
			.mwan4-top-tabs-bar {
				display: flex;
				justify-content: space-between;
				align-items: center;
				flex-wrap: wrap;
				gap: 10px;
				margin-bottom: 14px;
			}
			.mwan4-top-tabs {
				display: inline-flex;
				padding: 3px;
				gap: 3px;
				background: var(--mw-surface-2);
				border: 1px solid var(--mw-line);
				border-radius: 10px;
			}
			.mwan4-top-tab {
				padding: 6px 16px !important;
				font-size: 13px !important;
				font-weight: 600 !important;
				color: var(--mw-muted) !important;
				background: transparent !important;
				border: 0 !important;
				border-radius: 7px !important;
				cursor: pointer;
				transition: all .16s ease;
				box-shadow: none !important;
			}
			.mwan4-top-tab:hover {
				color: var(--mw-fg) !important;
			}
			.mwan4-top-tab.active {
				color: var(--mw-fg) !important;
				background: var(--mw-surface) !important;
				box-shadow: 0 1px 4px rgba(15, 23, 42, 0.10) !important;
			}
			.mwan4-metric-switch {
				display: inline-flex;
				padding: 2px;
				gap: 2px;
				background: var(--mw-surface-2);
				border: 1px solid var(--mw-line);
				border-radius: 8px;
			}
			.mwan4-metric-btn {
				padding: 4px 11px !important;
				font-size: 11.5px !important;
				font-weight: 600 !important;
				color: var(--mw-muted) !important;
				background: transparent !important;
				border: 0 !important;
				border-radius: 6px !important;
				cursor: pointer;
				box-shadow: none !important;
			}
			.mwan4-metric-btn.active {
				color: var(--mw-info) !important;
				background: var(--mw-info-bg) !important;
			}

			/* ---- KPI Tiles ---- */
			.mwan4-summary {
				display: grid;
				grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
				gap: 11px;
				margin-bottom: 13px;
			}
			.mwan4-tile {
				display: flex;
				flex-direction: column;
				gap: 4px;
				padding: 13px 15px;
				background: var(--mw-surface);
				border: 1px solid var(--mw-line);
				border-radius: var(--mw-radius);
				box-shadow: var(--mw-shadow);
				min-width: 0;
			}
			.mwan4-tile-key {
				font-size: 11.5px;
				font-weight: 500;
				color: var(--mw-muted);
			}
			.mwan4-tile-val {
				display: inline-flex;
				align-items: center;
				gap: 8px;
				font-size: 18px;
				font-weight: 700;
				color: var(--mw-fg);
				font-variant-numeric: tabular-nums;
				overflow: hidden;
				text-overflow: ellipsis;
				white-space: nowrap;
			}
			.mwan4-tile-val-sm {
				font-size: 14px;
				font-weight: 650;
			}
			.mwan4-tile-sub {
				font-size: 11px;
				color: var(--mw-muted);
				white-space: nowrap;
				overflow: hidden;
				text-overflow: ellipsis;
			}

			/* ---- Traffic Distribution & Kernel Telemetry Panel ---- */
			.mwan4-balance-panel {
				padding: 13px 16px;
				margin-bottom: 14px;
				background: var(--mw-surface);
				border: 1px solid var(--mw-line);
				border-radius: var(--mw-radius);
				box-shadow: var(--mw-shadow);
			}
			.mwan4-bal-head {
				display: flex;
				justify-content: space-between;
				align-items: center;
				flex-wrap: wrap;
				gap: 6px 12px;
				margin-bottom: 8px;
			}
			.mwan4-bal-title {
				font-size: 12.5px;
				font-weight: 650;
				color: var(--mw-fg);
			}
			.mwan4-bal-total {
				font-weight: 600;
				color: var(--mw-muted);
			}
			.mwan4-bal-target {
				font-size: 11.5px;
				color: var(--mw-muted);
				font-variant-numeric: tabular-nums;
			}
			.mwan4-bal-track {
				display: flex;
				width: 100%;
				height: 10px;
				border-radius: 999px;
				overflow: hidden;
				background: var(--mw-track);
				gap: 2px;
				margin-bottom: 9px;
			}
			.mwan4-bal-seg {
				height: 100%;
				transition: width .4s cubic-bezier(.4,0,.2,1);
				min-width: 2px;
			}
			.mwan4-bal-seg.idle {
				opacity: .38;
			}
			.mwan4-bal-legend {
				display: flex;
				flex-wrap: wrap;
				gap: 8px 16px;
				font-size: 12px;
				color: var(--mw-fg);
			}
			.mwan4-bal-legend-item {
				display: inline-flex;
				align-items: center;
				gap: 6px;
			}
			.mwan4-bal-rate {
				color: var(--mw-muted);
				font-size: 11.5px;
			}
			.mwan4-kmod-strip {
				display: flex;
				flex-wrap: wrap;
				align-items: center;
				gap: 6px 14px;
				margin-top: 10px;
				padding-top: 10px;
				border-top: 1px dashed var(--mw-line-strong);
				font-size: 11.5px;
				color: var(--mw-muted);
			}
			.mwan4-kmod-badge {
				padding: 2px 8px;
				border-radius: 6px;
				font-weight: 600;
				font-size: 11px;
			}
			.mwan4-kmod-badge.ok {
				background: var(--mw-info-bg);
				color: var(--mw-info);
			}
			.mwan4-kmod-badge.muted {
				background: var(--mw-surface-3);
				color: var(--mw-muted);
			}
			.mwan4-kmod-kv b {
				color: var(--mw-fg);
				font-weight: 600;
			}

			/* ---- WAN Cards ---- */
			.mwan4-cards-grid {
				display: grid;
				grid-template-columns: repeat(auto-fit, minmax(330px, 1fr));
				gap: 14px;
				margin-bottom: 16px;
			}
			.mwan4-card {
				margin: 0 !important;
				padding: 15px 17px !important;
				background: var(--mw-surface) !important;
				border: 1px solid var(--mw-line) !important;
				border-top: 3px solid var(--mw-ok) !important;
				border-radius: var(--mw-radius) !important;
				box-shadow: var(--mw-shadow) !important;
				color: var(--mw-fg) !important;
				transition: box-shadow .18s ease, transform .18s ease, border-color .18s ease;
			}
			.mwan4-card:hover {
				box-shadow: var(--mw-shadow-hover) !important;
				transform: translateY(-1px);
			}
			.mwan4-card-down     { border-top-color: var(--mw-bad) !important; }
			.mwan4-card-degraded { border-top-color: var(--mw-warn) !important; }
			.mwan4-card-local    { border-top-color: var(--mw-warn) !important; }
			.mwan4-card-stale {
				border-style: dashed !important;
				opacity: .78;
			}
			.mwan4-card-head {
				display: flex;
				justify-content: space-between;
				align-items: center;
				gap: 10px;
				padding-bottom: 10px;
				margin-bottom: 12px;
				border-bottom: 1px solid var(--mw-line);
			}
			.mwan4-card-id {
				display: flex;
				align-items: center;
				gap: 8px;
				min-width: 0;
				overflow: hidden;
				white-space: nowrap;
			}
			.mwan4-card-title {
				font-size: 15.5px;
				font-weight: 700;
				color: var(--mw-fg);
			}
			.mwan4-card-ip {
				color: var(--mw-muted);
				font-size: 11.5px;
				font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
				padding: 1px 6px;
				border-radius: 5px;
				background: var(--mw-surface-2);
				overflow: hidden;
				text-overflow: ellipsis;
			}
			.mwan4-card-alert {
				margin: 0 0 11px 0;
				padding: 7px 10px;
				border-radius: 7px;
				background: var(--mw-warn-bg);
				color: var(--mw-fg);
				font-size: 11.5px;
				line-height: 1.45;
				word-break: break-word;
			}
			.mwan4-card-stale .mwan4-card-alert,
			.mwan4-card-down .mwan4-card-alert {
				background: var(--mw-bad-bg);
			}

			.mwan4-stats-grid {
				display: grid;
				grid-template-columns: repeat(4, minmax(0, 1fr));
				gap: 10px;
				margin-bottom: 12px;
			}
			.mwan4-stat-item {
				display: flex;
				flex-direction: column;
				min-width: 0;
			}
			.mwan4-stat-label {
				color: var(--mw-muted);
				font-size: 11px;
				margin-bottom: 2px;
			}
			.mwan4-stat-val {
				display: inline-flex;
				align-items: center;
				gap: 5px;
				font-size: 13px;
				font-weight: 650;
				color: var(--mw-fg);
				font-variant-numeric: tabular-nums;
				min-width: 0;
				overflow: hidden;
				text-overflow: ellipsis;
				white-space: nowrap;
			}
			.mwan4-mono {
				font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
				font-size: 12px;
				font-weight: 550;
			}
			.mwan4-tile-val.mwan4-mono {
				font-size: 16.5px;
				font-weight: 700;
			}

			/* ---- Throughput & Load ---- */
			.mwan4-rate-box {
				padding: 9px 11px;
				margin-bottom: 10px;
				border-radius: 8px;
				background: var(--mw-surface-2);
			}
			.mwan4-rate-row {
				display: flex;
				justify-content: space-between;
				align-items: center;
				gap: 8px;
			}
			.mwan4-rate-pair {
				display: inline-flex;
				align-items: center;
				gap: 7px;
				font-size: 12.5px;
				font-weight: 650;
				font-variant-numeric: tabular-nums;
			}
			.mwan4-rate-sep {
				color: var(--mw-muted);
				opacity: .5;
			}
			.mwan4-load-tag {
				font-size: 11px;
				font-weight: 600;
				color: var(--mw-muted);
				font-variant-numeric: tabular-nums;
			}
			.mwan4-load-tag.warn {
				color: var(--mw-warn);
			}
			.mwan4-meter-load {
				margin-top: 7px;
			}

			/* ---- SVG Sparkline ---- */
			.mwan4-spark-wrap {
				margin: 4px 0 11px 0;
			}
			.mwan4-spark-head {
				display: flex;
				justify-content: space-between;
				align-items: center;
				font-size: 10.5px;
				color: var(--mw-muted);
				margin-bottom: 3px;
			}
			.mwan4-spark-peak {
				font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
			}
			.mwan4-spark-svg {
				display: block;
				width: 100%;
				height: 46px;
				border-radius: 6px;
				background: var(--mw-surface-2);
				border: 1px solid var(--mw-line);
			}
			.mwan4-svg-grid {
				stroke: var(--mw-line);
				stroke-width: 1;
				stroke-dasharray: 3 3;
			}

			/* ---- Meters & Footer ---- */
			.mwan4-meter {
				width: 100%;
				height: 5px;
				background: var(--mw-track);
				border-radius: 999px;
				overflow: hidden;
			}
			.mwan4-meter-sm {
				width: 50px;
				height: 4px;
				flex: 0 0 auto;
			}
			.mwan4-meter-fill {
				display: block;
				height: 100%;
				border-radius: 999px;
				background: var(--mw-muted);
				transition: width .35s ease;
			}
			.mwan4-meter-fill.ok   { background: var(--mw-ok); }
			.mwan4-meter-fill.warn { background: var(--mw-warn); }
			.mwan4-meter-fill.bad  { background: var(--mw-bad); }

			.mwan4-card-footer {
				display: flex;
				justify-content: space-between;
				align-items: center;
				flex-wrap: wrap;
				gap: 8px;
				font-size: 11.5px;
				color: var(--mw-muted);
				font-variant-numeric: tabular-nums;
			}
			.mwan4-loss-inline {
				display: inline-flex;
				align-items: center;
				gap: 6px;
			}
			.mwan4-loss-val {
				color: var(--mw-fg);
				font-weight: 600;
			}
			.mwan4-counters {
				display: inline-flex;
				align-items: center;
				gap: 6px;
			}
			.mwan4-proto-tag,
			.mwan4-flows-tag {
				padding: 1px 6px;
				border-radius: 4px;
				font-size: 10.5px;
				font-weight: 600;
				background: var(--mw-surface-3);
				color: var(--mw-fg);
			}
			.mwan4-counters-sep {
				opacity: .45;
			}

			.mwan4-empty {
				grid-column: 1 / -1;
				padding: 28px 18px;
				border: 1px dashed var(--mw-line-strong);
				border-radius: var(--mw-radius);
				color: var(--mw-muted);
				font-size: 13px;
				text-align: center;
			}

			.mwan4-log-pre {
				max-height: 60vh;
				overflow: auto;
				padding: 12px;
				border-radius: 8px;
				background: #0f172a;
				color: #e2e8f0;
				font-size: 11.5px;
				line-height: 1.5;
				font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
				white-space: pre-wrap;
				word-break: break-all;
			}

			/* ---- LuCI Config Form Polish ---- */
			.mwan4-view .cbi-map > h2 {
				display: none;
			}
			.mwan4-view .cbi-section {
				border-radius: var(--mw-radius);
				border: 1px solid var(--mw-line);
				box-shadow: var(--mw-shadow);
				margin-bottom: 16px;
				overflow: hidden;
			}
			.mwan4-view .cbi-section > h3 {
				font-size: 14px;
				font-weight: 700;
			}
			.mwan4-view .cbi-section-node {
				overflow-x: auto;
			}
			.mwan4-view table.cbi-section-table {
				table-layout: auto;
				width: 100%;
			}
			.mwan4-view table.cbi-section-table th,
			.mwan4-view table.cbi-section-table td {
				padding: 5px 8px !important;
				font-size: 12.5px !important;
				line-height: 1.38 !important;
				vertical-align: middle !important;
			}
			.mwan4-view table.cbi-section-table tr.cbi-section-table-descr th {
				font-size: 11px !important;
				font-weight: 400 !important;
				color: var(--mw-muted) !important;
				padding-top: 0 !important;
				text-align: left;
				white-space: normal !important;
				overflow: hidden !important;
				word-break: break-word;
			}
			.mwan4-view .mwan4-hero,
			.mwan4-view .mwan4-summary,
			.mwan4-view .mwan4-balance-panel,
			.mwan4-view .mwan4-cards-grid,
			.mwan4-view table.cbi-section-table {
				-webkit-user-select: text;
				user-select: text;
			}
			.mwan4-view table.cbi-section-table input.cbi-input-text,
			.mwan4-view table.cbi-section-table input.cbi-input-select,
			.mwan4-view table.cbi-section-table .cbi-dropdown {
				width: 100% !important;
				min-width: 0 !important;
				height: auto !important;
				min-height: 27px !important;
				padding: 2px 7px !important;
				font-size: 12.5px !important;
				border-radius: 6px !important;
				box-shadow: none !important;
			}
			.mwan4-view table.cbi-section-table .cbi-dynlist {
				min-width: 0 !important;
			}
			.mwan4-view table.cbi-section-table .cbi-dynlist > .item {
				margin: 0 0 2px 0 !important;
			}
			.mwan4-view table.cbi-section-table .cbi-dynlist > .item > input {
				min-width: 0 !important;
			}
			.mwan4-view table.cbi-section-table .cbi-button {
				min-height: 0 !important;
				padding: 3px 10px !important;
				font-size: 12px !important;
				border-radius: 6px !important;
			}
			.mwan4-view input[id$="-name"],
			.mwan4-view select[id$="-name"] {
				max-width: 180px !important;
			}
			.mwan4-view .cbi-value-field > span.control-group > input[id$="-name"] {
				flex: 0 1 180px !important;
			}

			@media (max-width: 768px) {
				.mwan4-hero-main { align-items: flex-start; }
				.mwan4-cards-grid { grid-template-columns: 1fr; }
				.mwan4-stats-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
				.mwan4-summary { grid-template-columns: repeat(2, minmax(0, 1fr)); }
			}

			.mwan4-view * {
				scrollbar-width: thin;
				scrollbar-color: var(--mw-line-strong) transparent;
			}
			.mwan4-view ::-webkit-scrollbar { width: 8px; height: 8px; }
			.mwan4-view ::-webkit-scrollbar-track { background: transparent; }
			.mwan4-view ::-webkit-scrollbar-thumb {
				background: var(--mw-line-strong);
				border-radius: 4px;
			}
		`);

		this.lastStatusData = statusData;
		this.recordTrend(statusData);
		var initialFresh = computeFreshness(statusData);

		var monitorPane = E('div', {
			'id': 'mwan4_pane_monitor',
			'style': activeTopTab === 'monitor' ? '' : 'display: none'
		}, [
			this.renderKpiAndBalance(statusData),
			this.cardsContainer(statusData, initialFresh)
		]);

		var configPane = E('div', {
			'id': 'mwan4_pane_config',
			'style': activeTopTab === 'config' ? '' : 'display: none'
		});

		var viewRoot = E('div', { 'class': 'mwan4-view' }, [
			styleNode,
			this.renderTopBar(statusData, initialFresh),
			monitorPane,
			configPane
		]);

		this.viewRoot = viewRoot;
		this.pollMisses = 0;
		this.pollFn = this.updateDashboard.bind(this);
		if (currentPollSecs > 0)
			poll.add(this.pollFn, currentPollSecs);

		m = new form.Map('mwan4', _('MWAN4 Configuration'));
		this.map = m;

		s = m.section(form.NamedSection, 'global', 'global', _('Global Settings'));
		s.tab('basic', _('Common'));
		s.tab('kernel', _('Balancing'));
		s.tab('advanced', _('Advanced'));

		/* ---- Common Tab ---- */
		o = s.taboption('basic', form.Flag, 'enabled', _('Enable Service'));
		o.default = o.enabled;
		o.rmempty = false;

		o = s.taboption('basic', form.ListValue, 'ecmp_mode', _('Routing Mode'));
		o.value('auto', _('Automatic (recommended)'));
		o.value('resilient', _('Resilient multipath'));
		o.value('standard', _('Standard ECMP'));
		o.default = 'auto';
		o.rmempty = false;
		o.description = _('Automatic uses resilient nexthop groups on OpenWrt 25+ so existing connections stay put during failover and rebalancing.');

		o = s.taboption('basic', form.ListValue, 'weight_mode', _('Weight Mode'));
		o.value('static', _('Static weights'));
		o.value('quality', _('Quality-aware'));
		o.value('aggregate', _('Bandwidth aggregation (multi-flow)'));
		o.default = 'static';
		o.rmempty = false;
		o.description = _('Bandwidth aggregation spreads concurrent connections by measured free bandwidth. A single TCP connection still uses one WAN; fill max_mbps on every member for correct proportions.');

		o = s.taboption('basic', form.Value, 'check_interval_ms', _('Probe Interval (ms)'));
		o.datatype = 'uinteger';
		o.default = '1000';
		o.rmempty = false;

		o = s.taboption('basic', form.Value, 'probe_timeout_ms', _('Probe Timeout (ms)'));
		o.datatype = 'uinteger';
		o.default = '800';
		o.rmempty = false;

		o = s.taboption('basic', form.Value, 'consecutive_fail_down', _('Failure Threshold'));
		o.datatype = 'uinteger';
		o.default = '4';
		o.rmempty = false;
		o.description = _('Consecutive probe timeouts before a WAN is marked offline.');

		o = s.taboption('basic', form.Value, 'recovery_success_count', _('Recovery Threshold'));
		o.datatype = 'uinteger';
		o.default = '3';
		o.rmempty = false;
		o.description = _('Consecutive successful probes before an offline WAN rejoins the pool.');

		/* ---- Balancing Tab ---- */
		o = s.taboption('kernel', form.Flag, 'nft_enabled', _('NSS / nftables First-Packet Balancing'));
		o.default = o.enabled;
		o.rmempty = false;
		o.description = _('Uses minimal nftables first-packet ct-mark and per-WAN single-path tables for Qualcomm NSS/ECM hardware offload. Stopping or restarting mwan4 keeps active connections uninterrupted; disabling uses pure native FIB ECMP.');

		o = s.taboption('kernel', form.ListValue, 'nft_balance_mode', _('New-Flow Dispatch Mode'));
		o.value('flow', _('Per-flow SWRR (recommended)'));
		o.value('src_dst', _('Stateless Source+Dest IP hash'));
		o.default = 'flow';
		o.rmempty = false;
		o.depends('nft_enabled', '1');
		o.description = _('Per-flow SWRR spreads new connections smoothly by weight while pinning each established connection via ct-mark. Source+Dest hash keeps connections to the same server on one WAN without stateful caches.');

		o = s.taboption('kernel', form.ListValue, 'multipath_hash_policy', _('Hash Policy'));
		o.value('l4', _('Per-connection (recommended)'));
		o.value('l3', _('Per-IP address'));
		o.value('inner', _('Tunnel inner header'));
		o.default = 'l4';
		o.rmempty = false;
		o.description = _('Applies to native ECMP fallback routing. L4 spreads separate connections to the same destination across WANs; L3 puts all connections to one IP on a single WAN.');

		o = s.taboption('kernel', form.Value, 'resilient_idle_timer_secs', _('Resilient Idle Timer (s)'));
		o.datatype = 'range(1,3600)';
		o.default = '30';
		o.rmempty = false;

		o = s.taboption('kernel', form.Value, 'resilient_unbalanced_timer_secs', _('Resilient Rebalance Timer (s)'));
		o.datatype = 'range(0,3600)';
		o.default = '0';
		o.rmempty = false;
		o.description = _('0 disables forced migration of active connections (recommended). Set >0 only if you want ECMP to forcibly move active buckets after this timeout.');

		/* ---- Advanced Tab ---- */
		o = s.taboption('advanced', form.Value, 'window_size', _('Window Size'));
		o.datatype = 'range(1,1024)';
		o.default = '10';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'loss_threshold_down', _('DOWN Loss Threshold'));
		o.datatype = 'ufloat';
		o.default = '0.5';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'max_rtt_ms', _('Max RTT (ms)'));
		o.datatype = 'ufloat';
		o.default = '1500';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'rtt_fail_count', _('RTT Fail Count'));
		o.datatype = 'uinteger';
		o.default = '3';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'degrade_loss_threshold', _('Degrade Loss Threshold'));
		o.datatype = 'ufloat';
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'degrade_hysteresis', _('Degrade Hysteresis'));
		o.datatype = 'ufloat';
		o.default = '0.1';
		o.rmempty = false;

		o = s.taboption('advanced', form.Flag, 'load_aware', _('Load-aware Shifting'));
		o.default = o.disabled;
		o.depends('weight_mode', 'static');
		o.depends('weight_mode', 'quality');

		o = s.taboption('advanced', form.Value, 'load_target_ratio', _('Load Target Ratio'));
		o.datatype = 'ufloat';
		o.default = '0.80';
		o.depends('load_aware', '1');

		o = s.taboption('advanced', form.Value, 'load_recover_ratio', _('Load Recover Ratio'));
		o.datatype = 'ufloat';
		o.default = '0.60';
		o.depends('load_aware', '1');

		o = s.taboption('advanced', form.Value, 'dynamic_weight_interval_ms', _('Weight Update Interval (ms)'));
		o.datatype = 'range(1000,3600000)';
		o.default = '10000';
		o.depends('weight_mode', 'quality');
		o.depends('weight_mode', 'aggregate');
		o.depends('load_aware', '1');

		o = s.taboption('advanced', form.Value, 'dynamic_weight_min_ratio', _('Min Weight Ratio'));
		o.datatype = 'ufloat';
		o.default = '0.25';
		o.depends('weight_mode', 'quality');
		o.depends('weight_mode', 'aggregate');
		o.depends('load_aware', '1');

		o = s.taboption('advanced', form.Flag, 'allow_dynamic_weights_on_standard', _('Dynamic Weights on Standard ECMP'));
		o.default = o.disabled;
		o.depends('ecmp_mode', 'standard');

		o = s.taboption('advanced', form.Flag, 'flush_conntrack', _('Flush Conntrack on DOWN'));
		o.default = o.enabled;

		o = s.taboption('advanced', form.Flag, 'flush_conntrack_on_switch', _('Flush Conntrack on Switch'));
		o.default = o.enabled;

		o = s.taboption('advanced', form.Flag, 'remove_routes_on_exit', _('Remove Routes on Exit'));
		o.default = o.disabled;

		/* ---- WAN Interfaces ---- */
		s = m.section(form.GridSection, 'interface', _('WAN Interfaces'));
		s.addremove = true;
		s.anonymous = false;

		o = s.option(form.Flag, 'enabled', _('Enable'));
		o.default = o.enabled;
		o.editable = true;

		o = s.option(form.Value, 'name', _('Interface'));
		o.rmempty = false;
		o.editable = true;
		o.description = _('Select a Linux network device (e.g. lan1, eth1, pppoe-wan1) or an OpenWrt logical interface.');
		ifaceChoices.forEach(function(item) {
			o.value(item.value, item.label);
		});

		o = s.option(form.Value, 'gateway', _('Gateway'));
		o.datatype = 'ip4addr';
		o.placeholder = '0.0.0.0';
		o.rmempty = true;
		o.editable = true;

		o = s.option(form.Value, 'gateway6', _('IPv6 Gateway'));
		o.datatype = 'ip6addr';
		o.rmempty = true;
		o.modalonly = true;

		o = s.option(form.Value, 'metric', _('Priority'));
		o.datatype = 'uinteger';
		o.default = '10';
		o.editable = true;

		o = s.option(form.Value, 'weight', _('Weight'));
		o.datatype = 'range(1,255)';
		o.default = '1';
		o.editable = true;

		o = s.option(form.Value, 'max_mbps', _('Bandwidth (Mbps)'));
		o.datatype = 'ufloat';
		o.editable = true;
		o.description = _('Downlink capacity used for capacity-proportional aggregation.');

		o = s.option(form.Value, 'up_mbps', _('Uplink (Mbps)'));
		o.datatype = 'ufloat';
		o.modalonly = true;

		o = s.option(form.DynamicList, 'probe_targets', _('Probe Targets'));
		o.datatype = 'ipaddrport(1)';
		o.default = ['223.5.5.5:53', '114.114.114.114:53'];
		o.description = _('TCP SYN targets used to judge whether this WAN is healthy.');

		o = s.option(form.DynamicList, 'underlay_targets', _('Tunnel Peers'));
		o.datatype = 'ip4addr';
		o.rmempty = true;
		o.modalonly = true;

		/* ---- Policy Routing ---- */
		s = m.section(form.GridSection, 'policy', _('Policy Routing'));
		s.addremove = true;
		s.anonymous = false;
		s.sortable = true;

		o = s.option(form.Value, 'name', _('Name'));
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.DynamicList, 'source', _('Source CIDR'));
		o.datatype = 'cidr4';
		o.placeholder = '192.168.3.0/24';
		o.editable = true;

		o = s.option(form.DynamicList, 'destination', _('Destination CIDR'));
		o.datatype = 'cidr4';
		o.editable = true;

		o = s.option(form.Value, 'interface', _('Target WAN'));
		o.rmempty = false;
		o.editable = true;
		uci.sections('mwan4', 'interface').forEach(function(sec) {
			var wanName = sec.name || sec['.name'];
			if (wanName) o.value(wanName, wanName);
		});

		o = s.option(form.Value, 'priority', _('Priority'));
		o.datatype = 'range(9000,9063)';
		o.placeholder = '9000';
		o.editable = true;

		var self = this;
		return m.render().then(function(formNode) {
			configPane.appendChild(formNode);
			alignDescrRows(formNode);
			requestAnimationFrame(function() {
				self.switchTopTab(activeTopTab);
			});
			return viewRoot;
		});
	},

	handleSave: function(ev) {
		var self = this;
		return this.map.parse().then(function() {
			var err = self.validateCrossFields();
			if (err) {
				ui.addNotification(null, E('p', err), 'error');
				return Promise.reject(new Error(err));
			}
			return self.super('handleSave', [ev]);
		});
	},

	handleSaveApply: function(ev, mode) {
		var self = this;
		return self.super('handleSaveApply', [ev, mode]).then(function() {
			ui.addNotification(null, E('p', _('MWAN4 configuration saved and applied.')), 'info');
		});
	}
});
