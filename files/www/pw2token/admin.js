/* PW2 口令器 V3 管理端脚本 (ES5 兼容) */
(function () {
	'use strict';

	var LUCI_BASE = '/cgi-bin/luci';
	try {
		var q = new URLSearchParams(location.search);
		if (q.get('luci')) LUCI_BASE = decodeURIComponent(q.get('luci'));
	} catch (e) {}
	var API = LUCI_BASE + '/admin/services/pw2token/api';

	var S = { status: {}, nodes: [], tokens: [], bound: [], settings: {}, subs: [], license: null };

	function $(id) { return document.getElementById(id); }
	function esc(s) {
		return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
			return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
		});
	}
	function fmtTime(ts) {
		if (!ts || ts <= 0) return '—';
		var d = new Date(ts * 1000);
		function p(n) { return n < 10 ? '0' + n : '' + n; }
		return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
	}
	var toastTimer = null;
	function toast(msg, type) {
		var el = $('toast');
		el.textContent = msg;
		el.className = 'msg show' + (type ? ' ' + type : '');
		clearTimeout(toastTimer);
		toastTimer = setTimeout(function () { el.className = 'msg'; }, 3500);
	}
	function copyText(text, okMsg) {
		if (!text) { toast('没有可复制的内容', 'err'); return; }
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(text).then(function () { toast(okMsg || '已复制', 'ok'); },
				function () { window.prompt('请手动复制', text); });
			return;
		}
		window.prompt('请手动复制', text);
	}

	function api(action, params) {
		var payload = { action: action };
		Object.keys(params || {}).forEach(function (k) {
			if (params[k] !== undefined && params[k] !== null) payload[k] = params[k];
		});
		return fetch(API, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(payload),
			cache: 'no-store',
			credentials: 'same-origin'
		}).then(function (r) {
			if (r.status === 403) throw new Error('LuCI 登录已过期，请重新登录');
			return r.json().catch(function () { throw new Error('响应格式异常 HTTP ' + r.status); });
		}).then(function (res) {
			if (!res.ok) throw new Error(res.message || res.error || '操作失败');
			return res;
		});
	}

	/* ---------------- 多选 + Shift 区间选择 ---------------- */
	var LISTS = {
		bound:  { item: '.bind-chk',  all: 'bind-check-all',  count: 'bind-sel-count',  btns: ['btn-batch-unbind'], last: -1 },
		gen:    { item: '.gen-chk',   all: 'gen-check-all',   count: 'gen-sel-count',   btns: [], last: -1 },
		tokens: { item: '.tok-chk',   all: 'token-check-all', count: 'token-sel-count', btns: ['btn-token-unbind', 'btn-token-delete'], last: -1 },
		nodes:  { item: '.node-chk',  all: 'node-check-all',  count: 'node-sel-count',  btns: ['btn-batch-chain', 'btn-node-delete'], last: -1 }
	};
	function rowsOf(k) { return Array.prototype.slice.call(document.querySelectorAll(LISTS[k].item)); }
	function selVals(k) { return rowsOf(k).filter(function (c) { return c.checked; }).map(function (c) { return c.value; }); }
	function updateSel(k) {
		var cfg = LISTS[k], rows = rowsOf(k), sel = rows.filter(function (c) { return c.checked; });
		var ce = $(cfg.count);
		if (ce) ce.innerHTML = '已选 <b>' + sel.length + '</b>' + (rows.length ? ' / ' + rows.length : '');
		var all = $(cfg.all);
		if (all) {
			all.checked = rows.length > 0 && sel.length === rows.length;
			all.indeterminate = sel.length > 0 && sel.length < rows.length;
		}
		cfg.btns.forEach(function (bid) {
			var b = $(bid); if (b) b.disabled = (sel.length === 0);
		});
	}
	document.addEventListener('click', function (ev) {
		var el = ev.target;
		if (!el || el.tagName !== 'INPUT' || el.type !== 'checkbox') return;
		Object.keys(LISTS).forEach(function (k) {
			var cfg = LISTS[k];
			if (el.matches && el.matches(cfg.item)) {
				var rows = rowsOf(k), idx = rows.indexOf(el);
				if (ev.shiftKey && cfg.last >= 0 && idx >= 0 && cfg.last !== idx) {
					var a = Math.min(cfg.last, idx), b = Math.max(cfg.last, idx);
					for (var i = a; i <= b; i++) rows[i].checked = el.checked;
				}
				cfg.last = idx;
				updateSel(k);
			} else if (el.id === cfg.all) {
				rowsOf(k).forEach(function (c) { c.checked = el.checked; });
				cfg.last = -1;
				updateSel(k);
			}
		});
	});

	/* ---------------- 标签页切换 ---------------- */
	function activateTab(name) {
		if (name === 'license' && S.status.free_edition) name = 'bound';
		Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (t) {
			t.classList.toggle('active', t.getAttribute('data-tab') === name);
		});
		Array.prototype.forEach.call(document.querySelectorAll('.tabpane'), function (p) {
			p.classList.toggle('active', p.id === 'pane-' + name);
		});
	}
	Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (t) {
		t.addEventListener('click', function () { activateTab(t.getAttribute('data-tab')); });
	});

	/* ---------------- 渲染顶部状态与告警 ---------------- */
	function renderHeader() {
		var st = S.status || {};
		var free = !!(st.free_edition || st.edition === 'free');
		document.body.classList.toggle('free-edition', free);
		$('ver-pill').textContent = 'v' + (st.version || '3.0.0') + ' · ' + (free ? '免授权版' : '授权版') + ' · 蓝绿零中断';
		if (st.portal_url) $('btn-portal-link').href = st.portal_url;

		// 未授权横幅
		var lb = $('license-banner');
		var L = st.license || {};
		if (!free && !L.active) {
			lb.style.display = '';
			lb.innerHTML = '<b>系统未授权：功能已锁定</b> ' + esc(L.reasonText || '请到「授权」页导入 SG1 授权码') + '（网络恢复直连，导入后自动恢复）。';
		} else {
			lb.style.display = 'none';
		}

		// 容量预警
		var cap = st.capacity || {};
		var cw = $('cap-warnings');
		if (cap.warnings && cap.warnings.length) {
			cw.style.display = '';
			cw.innerHTML = cap.warnings.map(function (w) { return '<div class="alert warn">⚠ ' + esc(w) + '</div>'; }).join('');
		} else {
			cw.style.display = 'none';
		}

		// 徽章
		var eng = st.engine || {};
		var draining = (eng.slot_A && eng.slot_A.draining) || (eng.slot_B && eng.slot_B.draining);
		var b = [];
		b.push('<span class="badge ' + (eng.running ? 'ok' : 'warn') + '">sing-box 槽位 <b>' + esc(eng.active_slot || 'A') + '</b>'
			+ (eng.running ? (' 运行中 · ' + (eng.active_nodes || 0) + ' 节点 · ' + (eng.active_connections || 0) + ' 连接') : ' 待机')
			+ (draining ? ' · 旧槽排空中' : '') + '</span>');
		b.push('<span class="badge ' + (st.guard_ready ? 'ok' : 'err') + '">Kill Switch / IPv6：<b>' + (st.guard_ready ? '生效' : '未就绪') + '</b></span>');
		b.push('<span class="badge ' + (st.enabled ? 'ok' : 'warn') + '">门户：<b>' + (st.enabled ? '开启' : '关闭') + '</b></span>');
		b.push('<span class="badge ' + (st.cn_block ? 'ok' : '') + '">国内黑洞：<b>' + (st.cn_block ? '开' : '关') + '</b></span>');
		b.push('<span class="badge ' + (st.captive_guard ? 'ok' : 'warn') + '">防切4G/5G：<b>' + (st.captive_guard ? '开' : '关') + '</b></span>');
		b.push('<span class="badge ' + (st.dns_guard ? 'ok' : 'warn') + '">DNS加固：<b>' + (st.dns_guard ? '开' : '关') + '</b></span>');
		b.push('<span class="badge">设备：<b>' + (st.token_bound || 0) + '</b> 绑定 / <b>' + (st.token_unused || 0) + '</b> 待用</span>');
		b.push('<span class="badge">DHCP：<b>' + (cap.dhcp_leases || 0) + '/' + (cap.dhcp_capacity || 0) + '</b></span>');
		b.push('<span class="badge">内存：<b>' + (cap.singbox_rss_mb || 0) + 'MB</b> (FD ' + (cap.singbox_fds || 0) + ')</span>');
		if (!free) {
			b.push('<span class="badge ' + (L.active ? 'ok' : 'err') + '">授权：<b>' + (L.active ? (L.graceActive ? '宽限中' : '已授权') : '未授权') + '</b>'
				+ (L.active && L.remainingDays > 0 ? (' · 剩 ' + L.remainingDays + ' 天') : '') + '</span>');
		}
		$('badges').innerHTML = b.join('');
		$('btn-import-pw2').style.display = st.passwall2_present ? '' : 'none';
	}

	/* ---------------- 1. 渲染绑定设备表 ---------------- */
	function renderBound() {
		LISTS.bound.last = -1;
		var kw = ($('bound-search').value || '').trim().toLowerCase();
		var flt = $('bound-filter').value || 'all';
		var rows = (S.bound || []).filter(function (x) {
			if (flt === 'random_mac' && !x.random_mac) return false;
			if (flt === 'drifted' && !x.ip_drifted) return false;
			if (flt === 'shared_ip' && (x.same_exit_ip_devices || 0) <= 1) return false;
			if (flt === 'unhealthy' && x.node_alive !== false && x.node_exists !== false) return false;
			if (kw) {
				var hay = [x.display_name, x.mac, x.ip, x.node_name, x.code, x.exit_ip, x.country, x.city].join(' ').toLowerCase();
				if (hay.indexOf(kw) === -1) return false;
			}
			return true;
		});
		if (!rows.length) {
			$('bound-tbody').innerHTML = '<tr><td colspan="8" class="sub" style="text-align:center;padding:24px">暂无匹配的已绑定设备</td></tr>';
			updateSel('bound');
			return;
		}
		$('bound-tbody').innerHTML = rows.map(function (x) {
			var tags = [];
			if (x.proxy_ready) tags.push('<span class="pill ok">就绪</span>');
			else tags.push('<span class="pill err">未就绪</span>');
			if (x.random_mac) tags.push('<span class="pill warn" title="手机开启了随机MAC，可能掉绑">随机MAC</span>');
			if (x.ip_drifted) tags.push('<span class="pill err">IP漂移</span>');
			if ((x.same_exit_ip_devices || 0) > 1) tags.push('<span class="pill warn">同IP ' + x.same_exit_ip_devices + '台</span>');
			if (x.node_alive === false) tags.push('<span class="pill err">节点异常</span>');
			var exitText = x.exit_ip ? ('<span class="mono">' + esc(x.exit_ip) + '</span><br><span class="sub">' + esc((x.country || '') + (x.city ? ' · ' + x.city : '')) + '</span>') : '<span class="sub">待体检/巡检</span>';
			var chain = x.detour_name ? ('<div class="sub">中转: ' + esc(x.detour_name) + '</div>') : '';
			return '<tr>'
				+ '<td><input type="checkbox" class="bind-chk" value="' + esc(x.id) + '"></td>'
				+ '<td><b>' + esc(x.display_name) + '</b> <button class="btn sec sm act-rename" data-id="' + esc(x.id) + '" data-cur="' + esc(x.device_name || '') + '">改名</button>'
				+ '<div class="mono sub">' + esc(x.mac) + (x.ip ? (' · ' + esc(x.ip)) : '') + '</div></td>'
				+ '<td class="mono"><b>' + esc(x.code) + '</b></td>'
				+ '<td>' + esc(x.node_name) + ' <span class="pill gray">' + esc((x.node_protocol || '').toUpperCase()) + '</span>' + chain + '</td>'
				+ '<td>' + exitText + '</td>'
				+ '<td>' + tags.join(' ') + '</td>'
				+ '<td><div class="sub">' + fmtTime(x.bound_at) + '</div><div class="sub">' + (x.expires_at > 0 ? ('到期 ' + fmtTime(x.expires_at)) : '永久') + '</div></td>'
				+ '<td style="white-space:nowrap">'
				+ '<button class="btn sm act-check" data-mac="' + esc(x.mac) + '" data-name="' + esc(x.display_name) + '">TikTok 体检</button> '
				+ '<button class="btn danger sm act-unbind" data-id="' + esc(x.id) + '">解绑</button>'
				+ '</td></tr>';
		}).join('');
		updateSel('bound');
	}

	/* ---------------- 2. 渲染口令管理 ---------------- */
	function renderGenNodes() {
		LISTS.gen.last = -1;
		var kw = ($('gen-node-search').value || '').trim().toLowerCase();
		var list = (S.nodes || []).filter(function (n) {
			if (!kw) return true;
			return [n.name, n.group, n.protocol, n.server].join(' ').toLowerCase().indexOf(kw) !== -1;
		});
		$('gen-node-tbody').innerHTML = list.map(function (n) {
			var lim = (n.max_devices && n.max_devices > 0) ? (n.bound_count + '/' + n.max_devices) : (n.bound_count + '/不限');
			var h = n.health || {};
			return '<tr>'
				+ '<td><input type="checkbox" class="gen-chk" value="' + esc(n.id) + '"></td>'
				+ '<td><b>' + esc(n.name) + '</b></td>'
				+ '<td><span class="pill gray">' + esc(n.group || '') + '</span></td>'
				+ '<td>' + esc((n.protocol || '').toUpperCase()) + (n.detour_name ? (' <span class="pill info">链:' + esc(n.detour_name) + '</span>') : '') + '</td>'
				+ '<td class="mono">' + lim + '</td>'
				+ '<td class="mono sub">' + esc(h.exit_ip || '—') + (h.country ? (' ' + esc(h.country)) : '') + '</td>'
				+ '</tr>';
		}).join('');
		updateSel('gen');
	}

	function renderTokens() {
		LISTS.tokens.last = -1;
		var kw = ($('token-search').value || '').trim().toLowerCase();
		var flt = $('token-filter').value || 'all';
		var list = (S.tokens || []).filter(function (t) {
			if (flt !== 'all' && t.state !== flt) return false;
			if (kw) {
				var hay = [t.code, t.node_name, t.mac, t.device_name, t.hostname].join(' ').toLowerCase();
				if (hay.indexOf(kw) === -1) return false;
			}
			return true;
		});
		if (!list.length) {
			$('token-tbody').innerHTML = '<tr><td colspan="8" class="sub" style="text-align:center;padding:20px">暂无口令</td></tr>';
			updateSel('tokens');
			return;
		}
		$('token-tbody').innerHTML = list.map(function (t) {
			var stPill = t.state === 'bound' ? '<span class="pill ok">已绑定</span>' : '<span class="pill gray">未绑定</span>';
			var dev = t.state === 'bound' ? (esc(t.device_name || t.hostname || '未知设备') + ' <span class="mono sub">' + esc(t.mac || '') + '</span>') : '—';
			var val = t.validity_min > 0 ? (t.validity_min + ' 分钟') : '永久';
			return '<tr>'
				+ '<td><input type="checkbox" class="tok-chk" value="' + esc(t.id) + '"></td>'
				+ '<td class="mono"><b>' + esc(t.code) + '</b></td>'
				+ '<td>' + esc(t.node_name || t.node_id) + '</td>'
				+ '<td>' + stPill + '</td>'
				+ '<td>' + dev + '</td>'
				+ '<td>' + val + '</td>'
				+ '<td class="sub">' + fmtTime(t.created_at) + '</td>'
				+ '<td style="white-space:nowrap">'
				+ '<button class="btn sec sm act-token-qr" data-code="' + esc(t.code) + '" data-node="' + esc(t.node_name || t.node_id) + '">二维码</button>'
				+ '</td>'
				+ '</tr>';
		}).join('');
		updateSel('tokens');
	}

	/* ---------------- 3. 渲染节点与订阅管理 ---------------- */
	function renderNodesAndSubs() {
		LISTS.nodes.last = -1;
		var realNodes = (S.nodes || []).filter(function (n) { return !n.direct; });

		// 填充中转下拉与分组筛选
		var detourOpts = '<option value="">不走中转（单跳直连落地）</option>' + realNodes.map(function (n) {
			return '<option value="' + esc(n.id) + '">' + esc(n.name) + ' (' + esc(n.protocol) + ')</option>';
		}).join('');
		var curBulkD = $('bulk-detour').value, curBatchD = $('batch-chain-detour').value;
		$('bulk-detour').innerHTML = detourOpts;
		$('bulk-detour').value = curBulkD;
		$('batch-chain-detour').innerHTML = '<option value="">批量设中转：无（取消链式）</option>' + realNodes.map(function (n) {
			return '<option value="' + esc(n.id) + '">中转 → ' + esc(n.name) + '</option>';
		}).join('');
		$('batch-chain-detour').value = curBatchD;

		var groups = {}, curG = $('node-group-filter').value;
		realNodes.forEach(function (n) { if (n.group) groups[n.group] = true; });
		$('node-group-filter').innerHTML = '<option value="">全部分组 (' + realNodes.length + ')</option>' + Object.keys(groups).sort().map(function (g) {
			return '<option value="' + esc(g) + '">' + esc(g) + '</option>';
		}).join('');
		$('node-group-filter').value = curG;

		// 订阅表
		if (!(S.subs || []).length) {
			$('sub-tbody').innerHTML = '<tr><td colspan="4" class="sub" style="text-align:center;padding:12px">尚未添加订阅</td></tr>';
		} else {
			$('sub-tbody').innerHTML = S.subs.map(function (s) {
				return '<tr>'
					+ '<td><b>' + esc(s.name) + '</b>' + (s.last_error ? ('<div class="sub" style="color:var(--err)">' + esc(s.last_error) + '</div>') : '') + '</td>'
					+ '<td class="mono">' + (s.node_count || 0) + '</td>'
					+ '<td class="sub">' + fmtTime(s.updated_at) + '</td>'
					+ '<td style="white-space:nowrap">'
					+ '<button class="btn sec sm act-sub-sync" data-id="' + esc(s.id) + '">更新</button> '
					+ '<button class="btn danger sm act-sub-del" data-id="' + esc(s.id) + '">删除</button>'
					+ '</td></tr>';
			}).join('');
		}

		// 节点表
		var kw = ($('node-search').value || '').trim().toLowerCase();
		var gf = $('node-group-filter').value || '';
		var shown = realNodes.filter(function (n) {
			if (gf && n.group !== gf) return false;
			if (kw) {
				var h = n.health || {};
				var hay = [n.name, n.group, n.server, n.protocol, h.exit_ip, h.country].join(' ').toLowerCase();
				if (hay.indexOf(kw) === -1) return false;
			}
			return true;
		});
		if (!shown.length) {
			$('node-tbody').innerHTML = '<tr><td colspan="8" class="sub" style="text-align:center;padding:24px">暂无节点，请在上方批量导入或添加订阅</td></tr>';
			updateSel('nodes');
			return;
		}
		$('node-tbody').innerHTML = shown.map(function (n) {
			var h = n.health || {};
			var lim = (n.max_devices && n.max_devices > 0) ? (n.bound_count + ' / ' + n.max_devices) : (n.bound_count + ' / 不限');
			var ipHtml = '—';
			if (h.exit_ip) {
				ipHtml = '<span class="mono">' + esc(h.exit_ip) + '</span>'
					+ (h.ip_drifted ? ' <span class="pill err">漂移</span>' : '')
					+ ((n.same_exit_ip_nodes || 0) > 1 ? ' <span class="pill warn">撞IP</span>' : '')
					+ '<div class="sub">' + esc((h.country || '') + (h.city ? '·' + h.city : '') + (h.rtt_ms ? (' ' + h.rtt_ms + 'ms') : '')) + '</div>';
			} else if (h.alive === false) {
				ipHtml = '<span class="pill err">不可用</span><div class="sub">' + esc(h.last_error || '') + '</div>';
			}
			return '<tr>'
				+ '<td><input type="checkbox" class="node-chk" value="' + esc(n.id) + '"></td>'
				+ '<td><b>' + esc(n.name) + '</b><div class="sub">' + esc(n.group) + '</div></td>'
				+ '<td><span class="pill gray">' + esc((n.protocol || '').toUpperCase()) + '</span><div class="mono sub">' + esc(n.server) + ':' + esc(n.port) + '</div></td>'
				+ '<td>' + (n.detour_name ? ('<span class="pill info">' + esc(n.detour_name) + '</span>') : '<span class="sub">直出</span>') + '</td>'
				+ '<td class="mono">' + lim + '</td>'
				+ '<td>' + ipHtml + '</td>'
				+ '<td>' + (n.udp_mode === 'quic_downgrade' ? '<span class="pill warn">QUIC降级</span>' : '<span class="sub">正常</span>') + '</td>'
				+ '<td style="white-space:nowrap">'
				+ '<button class="btn sec sm act-probe-node" data-id="' + esc(n.id) + '">测速/落地</button>'
				+ ((n.bound_count || 0) > 0 ? (' <button class="btn danger sm act-unbind-node" data-id="' + esc(n.id) + '" data-name="' + esc(n.name) + '" data-cnt="' + (n.bound_count || 0) + '">清空绑定(' + (n.bound_count || 0) + ')</button>') : '')
				+ '</td></tr>';
		}).join('');
		updateSel('nodes');
	}

	/* ---------------- 4. 渲染设置与实时统计 ---------------- */
	function renderSettings() {
		var set = S.settings || {};
		var st = S.status || {};
		var cn = st.cn_block_state || {};
		var cap = st.capacity || {};
		var eng = st.engine || {};

		$('runtime-stats').innerHTML = [
			{ l: '活跃 sing-box 槽位', v: (eng.active_slot || 'A') + (eng.running ? ' (运行中)' : ' (未运行)') },
			{ l: 'Kill Switch 拦截包', v: cn.guard_dropped || 0 },
			{ l: 'DNS 加固拦截包', v: cn.dnsguard_dropped || 0 },
			{ l: '国内 ICMP 拦截包', v: cn.icmp_dropped || 0 },
			{ l: '国内 CIDR 集合条数', v: cn.cn_nets_count || 0 },
			{ l: 'Conntrack 使用', v: (cap.conntrack_count || 0) + '/' + (cap.conntrack_max || 0) }
		].map(function (x) {
			return '<div class="stat-box"><div class="lbl">' + esc(x.l) + '</div><div class="val">' + esc(x.v) + '</div></div>';
		}).join('');

		$('set-enabled').value = set.enabled ? '1' : '0';
		$('set-cn-block').value = set.cn_block ? '1' : '0';
		$('set-tiktok-guard').value = set.tiktok_guard !== false ? '1' : '0';
		$('set-captive-guard').value = set.captive_guard !== false ? '1' : '0';
		$('set-dns-guard').value = set.dns_guard ? '1' : '0';
		$('set-block-webrtc').value = set.block_webrtc ? '1' : '0';
		$('set-block-supl').value = set.block_supl ? '1' : '0';
		$('set-remote-dns').value = set.remote_dns || '1.1.1.1';
		$('set-remote-dns-proto').value = set.remote_dns_protocol || 'tcp';
		$('set-drain-sec').value = set.drain_timeout_sec || 120;
		$('set-patrol-min').value = set.patrol_interval_min != null ? set.patrol_interval_min : 15;
		$('set-token-len').value = set.token_length || 6;
		$('set-default-val').value = set.default_validity_min || 0;
		$('set-portal-domain').value = set.portal_domain != null ? set.portal_domain : 'c.cc';
		$('set-self-unbind-mode').value = set.self_unbind_mode || 'allow';
		$('set-self-unbind-pin').value = set.self_unbind_pin || '';
		$('set-portal-title').value = set.portal_title || '';
		$('set-portal-desc').value = set.portal_desc || '';
		$('set-whitelist').value = (set.whitelist || []).join('\n');
		$('set-site-allow').value = (set.site_allow || []).join('\n');
		$('set-site-block').value = (set.site_block || []).join('\n');
		var pdom = set.portal_domain ? (' · 手机快捷入口：http://' + set.portal_domain) : '';
		$('lan-info-text').textContent = '当前 LAN：' + (set.lan_if || '') + ' · ' + (set.lan_ip || '') + ' (' + (set.lan_cidr || '') + ')' + pdom;

		var locked = (!st.free_edition && !st.licensed);
		$('set-enabled').disabled = locked;
	}

	/* ---------------- 5. 渲染授权页 ---------------- */
	function renderLicense() {
		var st = S.status || {};
		if (st.free_edition) return;
		var L = st.license || {};
		$('lic-device').textContent = L.devicePretty || '—';
		$('lic-status-badge').innerHTML = L.active
			? '<span class="pill ok">' + (L.graceActive ? '24 小时宽限中' : '已授权') + '</span>'
			: '<span class="pill err">' + esc(L.reasonText || '未授权') + '</span>';
		var info = [];
		if (L.customer) info.push('客户: ' + L.customer);
		if (L.seq) info.push('序号: ' + L.seq);
		if (L.exp > 0) info.push('到期: ' + fmtTime(L.exp) + (L.remainingDays > 0 ? (' (剩 ' + L.remainingDays + ' 天)') : ''));
		$('lic-detail').textContent = info.join(' · ') || '请复制上方设备码发给管理员签发 SG1 授权码';
		$('btn-lic-grace').style.display = (!L.active && L.reason === 'expired' && !L.graceUsed) ? '' : 'none';
	}

	/* ---------------- 加载全量数据 ---------------- */
	function loadAll() {
		return api('list').then(function (res) {
			S.status = res.status || {};
			S.nodes = res.nodes || [];
			S.tokens = res.tokens || [];
			S.bound = res.bound || [];
			S.settings = res.settings || {};
			S.subs = res.subscriptions || [];
			renderHeader();
			renderBound();
			renderGenNodes();
			renderTokens();
			renderNodesAndSubs();
			renderSettings();
			renderLicense();
		}).catch(function (e) {
			toast(e.message, 'err');
		});
	}

	/* ---------------- TikTok 环境体检弹层 ---------------- */
	function openSelfcheck(mac, name) {
		$('mc-title').textContent = 'TikTok 网络环境体检 · ' + (name || mac);
		$('mc-body').innerHTML = '<p class="sub">正在通过活跃 sing-box 槽位复用探测出口 IP、TikTok 连通性与国内黑洞，约需 1~3 秒…</p>';
		$('modal-check').classList.add('show');
		api('selfcheck', { mac: mac }).then(function (r) {
			var html = '<div class="kv">'
				+ '<div class="k">绑定设备</div><div class="mono">' + esc(r.mac) + (r.random_mac ? ' <span class="pill warn">随机MAC</span>' : '') + '</div>'
				+ '<div class="k">当前节点</div><div><b>' + esc(r.node_name) + '</b></div>'
				+ '<div class="k">实际出口 IP</div><div><b class="mono" style="font-size:15px">' + esc(r.actual_ip || '—') + '</b>'
				+ (r.ip_drifted ? ' <span class="pill err">已漂移</span>' : ' <span class="pill ok">稳定</span>') + '</div>'
				+ '<div class="k">归属地 / 时区</div><div>' + esc([r.country, r.city, r.timezone].filter(Boolean).join(' · ') || '—') + '</div>'
				+ '<div class="k">ISP / ASN</div><div class="sub">' + esc([r.isp, r.asn].filter(Boolean).join(' · ') || '—') + '</div>'
				+ '<div class="k">探测耗时/源</div><div class="sub">' + (r.elapsed_ms || 0) + ' ms · ' + esc(r.ip_source || '') + '</div>'
				+ '</div>';
			html += '<h3>防封体检项</h3>';
			(r.checks || []).forEach(function (c) {
				var badge = c.status === 'ok' ? '<span class="pill ok">通过</span>' : (c.status === 'warn' ? '<span class="pill warn">注意</span>' : '<span class="pill err">风险</span>');
				html += '<div class="check-item ' + esc(c.status) + '"><div><b>' + esc(c.label) + '</b><div class="sub">' + esc(c.detail) + '</div></div><div>' + badge + '</div></div>';
			});
			if (r.phone_hints && r.phone_hints.length) {
				html += '<h3 style="margin-top:12px">手机侧配套建议</h3><div class="alert info">'
					+ r.phone_hints.map(function (h) { return '• ' + esc(h); }).join('<br>') + '</div>';
			}
			$('mc-body').innerHTML = html;
			loadAll();
		}).catch(function (e) {
			$('mc-body').innerHTML = '<div class="alert err">体检失败：' + esc(e.message) + '</div>';
		});
	}
	$('mc-close').addEventListener('click', function () { $('modal-check').classList.remove('show'); });
	$('modal-check').addEventListener('click', function (ev) { if (ev.target === $('modal-check')) $('modal-check').classList.remove('show'); });

	/* ---------------- 按钮与事件绑定 ---------------- */
	$('btn-refresh').addEventListener('click', function () { loadAll().then(function () { toast('已刷新', 'ok'); }); });
	$('btn-bluegreen').addEventListener('click', function () {
		toast('正在触发蓝绿双槽零中断热切…');
		api('apply', { force_reload: true }).then(function (r) {
			toast('热切完成，当前活跃槽位 ' + ((r.info && r.info.active_slot) || '') + '（存量连接平滑排空）', 'ok');
			loadAll();
		}).catch(function (e) { toast(e.message, 'err'); });
	});
	$('btn-repair').addEventListener('click', function () {
		api('repair').then(function () { toast('规则与引擎已修复', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
	});

	['bound-search', 'bound-filter'].forEach(function (id) { $(id).addEventListener('input', renderBound); $(id).addEventListener('change', renderBound); });
	$('gen-node-search').addEventListener('input', renderGenNodes);
	['token-search', 'token-filter'].forEach(function (id) { $(id).addEventListener('input', renderTokens); $(id).addEventListener('change', renderTokens); });
	['node-search', 'node-group-filter'].forEach(function (id) { $(id).addEventListener('input', renderNodesAndSubs); $(id).addEventListener('change', renderNodesAndSubs); });

	// 绑定设备表行操作
	$('bound-tbody').addEventListener('click', function (ev) {
		var el = ev.target;
		if (el.classList.contains('act-check')) {
			openSelfcheck(el.getAttribute('data-mac'), el.getAttribute('data-name'));
		} else if (el.classList.contains('act-unbind')) {
			var id = el.getAttribute('data-id');
			if (!confirm('确认解绑该设备？将立即断开其代理连接（不影响其他设备）。')) return;
			api('unbind', { ids: [id] }).then(function () { toast('已解绑（0 重载）', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
		} else if (el.classList.contains('act-rename')) {
			var id2 = el.getAttribute('data-id');
			var cur = el.getAttribute('data-cur') || '';
			var name = window.prompt('输入设备自定义名称（留空恢复自动名称）', cur);
			if (name === null) return;
			api('rename_binding', { id: id2, name: name }).then(function () { toast('已改名', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
		}
	});
	$('btn-batch-unbind').addEventListener('click', function () {
		var ids = selVals('bound');
		if (!ids.length || !confirm('确认批量解绑选中的 ' + ids.length + ' 台设备？')) return;
		api('unbind_batch', { ids: ids }).then(function (r) { toast('已解绑 ' + r.count + ' 台设备', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
	});

	// 口令生成与批量操作
	$('btn-gen-tokens').addEventListener('click', function () {
		var nodes = selVals('gen');
		if (!nodes.length) { toast('请先勾选至少一个节点', 'err'); return; }
		api('create', {
			nodes: nodes,
			count: parseInt($('gen-count').value, 10) || 1,
			validity: parseInt($('gen-validity').value, 10) || 0
		}).then(function (r) {
			toast('已生成 ' + r.count + ' 个口令并预热节点池', 'ok');
			loadAll();
		}).catch(function (e) { toast(e.message, 'err'); });
	});
	$('btn-copy-unused').addEventListener('click', function () {
		var sel = selVals('tokens');
		var set = {}; sel.forEach(function (id) { set[id] = true; });
		var lines = (S.tokens || []).filter(function (t) {
			return t.state === 'unused' && (!sel.length || set[t.id]);
		}).map(function (t) { return t.code + '  # ' + (t.node_name || t.node_id); });
		copyText(lines.join('\n'), '已复制 ' + lines.length + ' 条未绑定口令');
	});
	$('btn-token-unbind').addEventListener('click', function () {
		var ids = selVals('tokens');
		if (!ids.length || !confirm('确认解绑选中的口令？')) return;
		api('unbind_batch', { ids: ids }).then(function (r) { toast('已解绑 ' + r.count + ' 条', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
	});
	$('btn-token-delete').addEventListener('click', function () {
		var ids = selVals('tokens');
		if (!ids.length || !confirm('确认删除选中的 ' + ids.length + ' 条口令？')) return;
		api('delete', { ids: ids }).then(function (r) { toast('已删除 ' + r.count + ' 条口令', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
	});

	// 口令扫码绑定/换绑二维码弹层
	var qrCtx = { code: '', node: '', mode: 'ip' };
	function renderQrModal() {
		var lanIp = (S.status && S.status.lan_ip) || (S.settings && S.settings.lan_ip) || location.hostname;
		var pdom = (S.settings && S.settings.portal_domain) || (S.status && S.status.portal_domain) || '';
		var shortBtn = $('qr-mode-short');
		shortBtn.style.display = pdom ? '' : 'none';
		shortBtn.textContent = '短域名码（' + pdom + '）';
		if (qrCtx.mode === 'short' && !pdom) qrCtx.mode = 'ip';
		var url = (qrCtx.mode === 'short' && pdom)
			? ('http://' + pdom + '/?code=' + encodeURIComponent(qrCtx.code))
			: ('http://' + lanIp + '/pw2token/?code=' + encodeURIComponent(qrCtx.code));
		$('qr-code-text').textContent = qrCtx.code;
		$('qr-node-text').textContent = '目标节点：' + (qrCtx.node || '—');
		$('qr-url-text').textContent = url;
		$('qr-mode-ip').style.borderColor = qrCtx.mode === 'ip' ? 'var(--brand)' : '';
		$('qr-mode-short').style.borderColor = qrCtx.mode === 'short' ? 'var(--brand)' : '';
		try {
			$('qr-svg-wrap').innerHTML = window.PW2QR ? window.PW2QR.toSVG(url, 220) : '<div class="sub">二维码模块未加载</div>';
		} catch (e) {
			$('qr-svg-wrap').innerHTML = '<div class="sub">生成失败: ' + esc(e.message) + '</div>';
		}
	}
	$('token-tbody').addEventListener('click', function (ev) {
		var el = ev.target;
		if (el.classList.contains('act-token-qr')) {
			qrCtx.code = el.getAttribute('data-code') || '';
			qrCtx.node = el.getAttribute('data-node') || '';
			qrCtx.mode = 'ip';
			renderQrModal();
			$('modal-qr').classList.add('show');
		}
	});
	$('qr-close').addEventListener('click', function () { $('modal-qr').classList.remove('show'); });
	$('modal-qr').addEventListener('click', function (ev) { if (ev.target === $('modal-qr')) $('modal-qr').classList.remove('show'); });
	$('qr-mode-ip').addEventListener('click', function () { qrCtx.mode = 'ip'; renderQrModal(); });
	$('qr-mode-short').addEventListener('click', function () { qrCtx.mode = 'short'; renderQrModal(); });
	$('qr-copy-url').addEventListener('click', function () { copyText($('qr-url-text').textContent, '扫码绑定链接已复制'); });

	// 节点导入 / 链式 / 订阅 / PassWall2 迁移
	$('btn-bulk-import').addEventListener('click', function () {
		var txt = ($('bulk-node-text').value || '').trim();
		if (!txt) { toast('请先粘贴节点或住宅代理文本', 'err'); return; }
		api('node_import_bulk', {
			text: txt,
			group: $('bulk-group').value || '手动导入',
			detour_id: $('bulk-detour').value || '',
			max_devices: parseInt($('bulk-max-dev').value, 10) || 0,
			udp_mode: $('bulk-udp-mode').value || 'auto',
			create_token_count: parseInt($('bulk-gen-cnt').value, 10) || 0
		}).then(function (r) {
			var extra = (r.created_tokens && r.created_tokens.length) ? ('，并生成 ' + r.created_tokens.length + ' 个口令') : '';
			toast('成功导入 ' + r.count + ' 个节点' + extra, 'ok');
			$('bulk-node-text').value = '';
			loadAll();
		}).catch(function (e) { toast(e.message, 'err'); });
	});
	$('btn-import-pw2').addEventListener('click', function () {
		if (!confirm('将从本机 /etc/config/passwall2 导入所有真实节点（保留原节点 ID 以兼容历史口令）。是否继续？')) return;
		api('node_import_pw2').then(function (r) {
			toast('已迁移 ' + r.imported + ' 个节点（跳过 ' + r.skipped + ' 个分流/无效项）', 'ok');
			loadAll();
		}).catch(function (e) { toast(e.message, 'err'); });
	});
	$('btn-sub-add').addEventListener('click', function () {
		api('sub_save', { name: $('sub-name').value, url: $('sub-url').value }).then(function (r) {
			$('sub-name').value = ''; $('sub-url').value = '';
			toast('已添加订阅，正在拉取节点…', 'ok');
			return api('sub_sync', { id: r.subscription.id });
		}).then(function (r2) {
			toast('订阅更新成功，拉取 ' + r2.count + ' 个节点', 'ok');
			loadAll();
		}).catch(function (e) { toast(e.message, 'err'); loadAll(); });
	});
	$('sub-tbody').addEventListener('click', function (ev) {
		var el = ev.target, id = el.getAttribute('data-id');
		if (el.classList.contains('act-sub-sync')) {
			toast('正在拉取订阅…');
			api('sub_sync', { id: id }).then(function (r) { toast('已更新 ' + r.count + ' 个节点', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
		} else if (el.classList.contains('act-sub-del')) {
			var delN = confirm('删除订阅时是否同时删除该订阅导入的节点？（点确定=连节点一起删，取消=仅删订阅记录）');
			api('sub_delete', { id: id, delete_nodes: delN }).then(function () { toast('已删除订阅', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
		}
	});
	$('btn-batch-chain').addEventListener('click', function () {
		var ids = selVals('nodes');
		if (!ids.length) return;
		var maxStr = ($('batch-chain-max').value || '').trim();
		var payload = { ids: ids, detour_id: $('batch-chain-detour').value || '' };
		if (maxStr !== '') payload.max_devices = parseInt(maxStr, 10) || 0;
		var um = $('batch-chain-udp').value;
		if (um) payload.udp_mode = um;
		api('node_batch_chain', payload).then(function (r) {
			toast('已更新 ' + r.count + ' 个节点配置并蓝绿热切', 'ok');
			loadAll();
		}).catch(function (e) { toast(e.message, 'err'); });
	});
	$('btn-node-delete').addEventListener('click', function () {
		var ids = selVals('nodes');
		if (!ids.length || !confirm('确认删除选中的 ' + ids.length + ' 个节点？')) return;
		api('node_delete', { ids: ids }).then(function (r) { toast('已删除 ' + r.count + ' 个节点', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
	});
	$('node-tbody').addEventListener('click', function (ev) {
		var el = ev.target;
		if (el.classList.contains('act-probe-node')) {
			var id = el.getAttribute('data-id');
			el.disabled = true; el.textContent = '探测中…';
			api('node_probe', { id: id, check_tiktok: true }).then(function (r) {
				toast('落地 IP: ' + r.exit_ip + ' (' + (r.country || '') + ' ' + (r.rtt_ms || 0) + 'ms)', 'ok');
				loadAll();
			}).catch(function (e) { toast(e.message, 'err'); loadAll(); });
		} else if (el.classList.contains('act-unbind-node')) {
			var nid = el.getAttribute('data-id');
			var nname = el.getAttribute('data-name') || nid;
			var cnt = el.getAttribute('data-cnt') || '0';
			if (!confirm('确认一键解绑节点「' + nname + '」下的全部 ' + cnt + ' 台设备？（全程 0 重载）')) return;
			api('unbind_node', { node_id: nid }).then(function (r) {
				toast('已清空节点下 ' + (r.count || 0) + ' 台设备绑定', 'ok');
				loadAll();
			}).catch(function (e) { toast(e.message, 'err'); });
		}
	});

	// 保存设置
	$('btn-save-settings').addEventListener('click', function () {
		api('settings_save', {
			enabled: $('set-enabled').value === '1',
			cn_block: $('set-cn-block').value === '1',
			tiktok_guard: $('set-tiktok-guard').value === '1',
			captive_guard: $('set-captive-guard').value === '1',
			dns_guard: $('set-dns-guard').value === '1',
			block_webrtc: $('set-block-webrtc').value === '1',
			block_supl: $('set-block-supl').value === '1',
			remote_dns: $('set-remote-dns').value,
			remote_dns_protocol: $('set-remote-dns-proto').value,
			drain_timeout_sec: parseInt($('set-drain-sec').value, 10) || 120,
			patrol_interval_min: parseInt($('set-patrol-min').value, 10) || 0,
			token_length: parseInt($('set-token-len').value, 10) || 6,
			default_validity_min: parseInt($('set-default-val').value, 10) || 0,
			portal_domain: $('set-portal-domain').value,
			self_unbind_mode: $('set-self-unbind-mode').value,
			self_unbind_pin: $('set-self-unbind-pin').value,
			portal_title: $('set-portal-title').value,
			portal_desc: $('set-portal-desc').value,
			whitelist: $('set-whitelist').value,
			site_allow: $('set-site-allow').value,
			site_block: $('set-site-block').value
		}).then(function () {
			toast('设置已保存并蓝绿零中断生效', 'ok');
			loadAll();
		}).catch(function (e) { toast(e.message, 'err'); });
	});
	$('btn-redetect-lan').addEventListener('click', function () {
		api('redetect_lan').then(function (r) {
			toast('已重新探测 LAN: ' + (r.lan ? r.lan.cidr : ''), 'ok');
			loadAll();
		}).catch(function (e) { toast(e.message, 'err'); });
	});

	// 授权操作
	$('btn-copy-device').addEventListener('click', function () { copyText($('lic-device').textContent, '设备码已复制'); });
	$('lic-file').addEventListener('change', function (ev) {
		var f = ev.target.files && ev.target.files[0];
		if (!f) return;
		var rd = new FileReader();
		rd.onload = function () { $('lic-input').value = String(rd.result || '').trim(); };
		rd.readAsText(f);
	});
	$('btn-lic-activate').addEventListener('click', function () {
		api('license_activate', { code: $('lic-input').value }).then(function () {
			toast('授权导入成功并已生效', 'ok');
			$('lic-input').value = '';
			loadAll();
		}).catch(function (e) { toast(e.message, 'err'); });
	});
	$('btn-lic-grace').addEventListener('click', function () {
		api('license_grace').then(function () { toast('已启用 24 小时宽限', 'ok'); loadAll(); }).catch(function (e) { toast(e.message, 'err'); });
	});

	loadAll();
})();
