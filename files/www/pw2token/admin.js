/* PassWall2 口令器 管理端脚本 */
(function () {
	'use strict';

	var LUCI_BASE = '/cgi-bin/luci';
	try {
		var q = new URLSearchParams(location.search);
		if (q.get('luci')) LUCI_BASE = decodeURIComponent(q.get('luci'));
	} catch (e) { /* ignore */ }
	var API = LUCI_BASE + '/admin/services/pw2token/api';
	var state = { nodes: [], tokens: [], bound: [], settings: {}, status: null, license: null };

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
		var el = $('msg');
		el.textContent = msg;
		el.className = 'msg show' + (type ? ' ' + type : '');
		clearTimeout(toastTimer);
		toastTimer = setTimeout(function () { el.className = 'msg'; }, 3200);
	}

	function api(action, params) {
		var payload = { action: action };
		Object.keys(params || {}).forEach(function (k) { if (params[k] != null) payload[k] = params[k]; });
		return fetch(API, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(payload),
			cache: 'no-store',
			credentials: 'same-origin'
		}).then(function (r) {
			if (r.status === 403) throw new Error('未登录 LuCI 或登录已过期，请重新登录后再打开本页');
			return r.json().catch(function () { throw new Error('服务返回异常 (HTTP ' + r.status + ')'); });
		}).then(function (res) {
			if (!res.ok) throw new Error(res.message || res.error || '操作失败');
			return res;
		});
	}

	function stateLabel(t) {
		if (t.state === 'bound') {
			if (t.expires_at > 0 && t.expires_at < Math.floor(Date.now() / 1000)) return '<span class="state expired">已过期</span>';
			return '<span class="state bound">已绑定</span>';
		}
		return '<span class="state unused">未绑定</span>';
	}

	/* ---------------- 多选（含 Shift 区间选择） ---------------- */
	/*
	 * 三张表（节点 / 口令 / 绑定设备）统一走同一套选择逻辑：
	 *  - 点击 checkbox 多选；
	 *  - 按住 Shift 点击另一个 checkbox：选中两者之间的连续区间（按当前显示顺序）；
	 *  - 表头 checkbox = 全选/取消全选；
	 *  - 各列表工具栏显示「已选 N / 总数」并联动批量按钮可用状态。
	 */
	var LISTS = {
		nodes: { item: '.node-check', all: 'node-check-all', count: 'node-sel-count', last: -1 },
		tokens: { item: '.token-check', all: 'token-check-all', count: 'token-sel-count', last: -1 },
		bound: { item: '.bind-check', all: 'bind-check-all', count: 'bind-sel-count', last: -1 }
	};
	var BATCH_BUTTONS = {
		nodes: [],
		tokens: ['btn-token-unbind', 'btn-token-delete'],
		bound: ['btn-batch-unbind']
	};

	function rowsOf(key) {
		return Array.prototype.slice.call(document.querySelectorAll(LISTS[key].item));
	}
	function selectedValues(key) {
		return rowsOf(key).filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
	}
	function updateSelUI(key) {
		var cfg = LISTS[key];
		var rows = rowsOf(key);
		var selected = rows.filter(function (c) { return c.checked; });
		var countEl = $(cfg.count);
		if (countEl) {
			countEl.innerHTML = '已选 <b>' + selected.length + '</b>' + (rows.length ? ' / ' + rows.length : '');
		}
		var all = $(cfg.all);
		if (all) {
			all.checked = rows.length > 0 && selected.length === rows.length;
			all.indeterminate = selected.length > 0 && selected.length < rows.length;
		}
		(BATCH_BUTTONS[key] || []).forEach(function (id) {
			var btn = $(id);
			if (btn) { btn.disabled = selected.length === 0; }
		});
	}
	function updateAllSelUI() {
		Object.keys(LISTS).forEach(updateSelUI);
	}

	// 统一的事件委托：即使表格被重新渲染（DOM 替换）也不需要重新绑定
	document.addEventListener('click', function (ev) {
		var el = ev.target;
		if (!el || el.tagName !== 'INPUT' || el.type !== 'checkbox') return;
		var key;
		for (key in LISTS) {
			var cfg = LISTS[key];
			if (el.matches(cfg.item)) {
				var rows = rowsOf(key);
				var idx = rows.indexOf(el);
				if (ev.shiftKey && cfg.last >= 0 && cfg.last !== idx && idx >= 0) {
					var from = Math.min(cfg.last, idx);
					var to = Math.max(cfg.last, idx);
					for (var i = from; i <= to; i++) { rows[i].checked = el.checked; }
				}
				cfg.last = idx;
				updateSelUI(key);
				return;
			}
			if (el.id === cfg.all) {
				rowsOf(key).forEach(function (c) { c.checked = el.checked; });
				cfg.last = -1;
				updateSelUI(key);
				return;
			}
		}
	});

	/* ---------------- 授权（需授权版） ---------------- */

	function licState() {
		return state.license || (state.status && state.status.license) || {};
	}
	function isFreeEdition() {
		var st = state.status || {};
		return !!(st.free_edition || st.edition === 'free');
	}
	function applyEditionUI() {
		var free = isFreeEdition();
		document.body.classList.toggle('free-edition', free);
		var tab = document.querySelector('.tab[data-tab="license"]');
		if (tab) tab.style.display = free ? 'none' : '';
		var banner = $('license-banner');
		if (free && banner) banner.style.display = 'none';
		// 免授权版没有授权页：如果当前正好停在授权页，切回口令管理
		var pane = $('pane-license');
		if (free && pane && pane.classList.contains('active')) activateTab('tokens');
	}
	function licBadgeClass(L) {
		if (!L || !L.active) return 'err';
		return L.graceActive ? 'grace' : 'ok';
	}
	function licStatusText(L) {
		if (!L) return '读取中…';
		if (L.active) return L.graceActive ? '宽限中（24 小时）' : '已授权';
		return L.reasonText || '未授权';
	}
	function activateTab(name) {
		if (name === 'license' && isFreeEdition()) name = 'tokens';
		document.querySelectorAll('.tab').forEach(function (t) {
			t.classList.toggle('active', t.getAttribute('data-tab') === name);
		});
		document.querySelectorAll('.tabpane').forEach(function (p) {
			p.classList.toggle('active', p.id === 'pane-' + name);
		});
	}

	function renderLicenseBanner() {
		var banner = $('license-banner');
		if (!banner) return;
		if (isFreeEdition()) { banner.style.display = 'none'; return; }
		var L = licState();
		if (L.active) { banner.style.display = 'none'; return; }
		banner.style.display = '';
		var txt = $('license-banner-text');
		if (txt) {
			txt.innerHTML = '<b>系统未授权：口令器功能已锁定</b>　' + esc(L.reasonText || '请导入有效授权码。')
				+ '（强制门户保持关闭，已清理口令器写入的 ACL/防火墙集合；导入后自动恢复）';
		}
	}

	function renderLicense() {
		var L = licState();
		var S = state.status || {};
		if (!state.license) state.license = S.license || null;
		var dev = $('lic-device');
		if (dev) dev.textContent = L.devicePretty || '—';
		var wm = $('lic-watermark');
		if (wm) {
			wm.textContent = (L.customer || L.seq) ? ('授权给：' + (L.customer || '—')
				+ (L.seq ? ' · 序号 ' + L.seq : '') + (L.tag ? ' · 标记 ' + L.tag : '')) : '';
		}
		var badge = $('lic-status-badge');
		if (badge) {
			badge.className = 'lic-badge ' + licBadgeClass(L);
			badge.textContent = licStatusText(L);
		}
		var detail = $('lic-detail');
		if (detail) {
			var lines = [];
			if (L.active) {
				lines.push('<div><span class="k">到期时间</span>' + esc(fmtTime(L.exp))
					+ (L.remainingDays > 0 ? '（剩余 ' + L.remainingDays + ' 天）' : '') + '</div>');
				lines.push('<div><span class="k">生效时间</span>' + esc(fmtTime(L.nbf)) + '</div>');
				if (L.graceUntil > 0) {
					lines.push('<div><span class="k">宽限至</span>' + esc(fmtTime(L.graceUntil)) + '</div>');
				}
			} else {
				lines.push('<div><span class="k">原因</span>' + esc(L.reasonText || '未导入授权码') + '</div>');
				if (L.exp > 0) {
					lines.push('<div><span class="k">原到期</span>' + esc(fmtTime(L.exp))
						+ (L.graceUsed ? '（本期宽限已用）' : '') + '</div>');
				}
				lines.push('<div><span class="k">设备码</span>请确认复制的是本机设备码</div>');
			}
			detail.innerHTML = lines.join('');
		}
		var graceBtn = $('btn-license-grace');
		if (graceBtn) {
			var canGrace = (!L.active && L.reason === 'expired' && !L.graceUsed);
			graceBtn.style.display = canGrace ? '' : 'none';
		}
		// 未授权时不允许开启强制门户（后端也会拒绝并给出中文提示）
		var sel = $('set-enabled');
		if (sel) {
			sel.disabled = !L.active;
			sel.title = L.active ? '' : '请先导入有效授权码后再开启强制门户';
		}
		// 未授权时不执行任何丢包策略：WebRTC/STUN 阻断开关同样锁定（保存的偏好不会被清除）
		var wb = $('set-block-webrtc');
		if (wb) {
			wb.disabled = !L.active;
			wb.title = L.active ? '' : '请先导入有效授权码后再开启（未授权时不执行该网络策略）';
		}
	}

	function copyText(text, okMsg) {
		if (!text) { toast('没有可复制的内容', 'err'); return; }
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(text).then(function () { toast(okMsg, 'ok'); },
				function () { window.prompt('请手动复制', text); });
			return;
		}
		window.prompt('请手动复制', text);
	}

	function renderImportBusy(busy) {
		var btn = $('btn-license-activate');
		if (btn) { btn.disabled = !!busy; btn.textContent = busy ? '正在导入并生效…' : '导入并生效'; }
	}

	/* ---------------- 渲染 ---------------- */

	function renderBadges() {
		var st = state.status || {};
		var p2 = st.passwall2 || {};
		var L = state.license || st.license || {};
		var items = [];
		if (st.free_edition || st.edition === 'free') {
			items.push('<span class="badge ok">免授权版 · 无需授权码</span>');
		}
		if (p2.installed) {
			items.push('<span class="badge ok">PassWall2 已安装' + (p2.running ? ' · 运行中' : ' · 未运行') + '</span>');
		} else {
			items.push('<span class="badge err">未检测到 PassWall2</span>');
		}
		if (L.active) {
			items.push('<span class="badge ok">授权：<b>' + (L.graceActive ? '宽限中' : '已授权') + '</b>'
				+ (L.remainingDays > 0 ? ' · 剩余 ' + L.remainingDays + ' 天' : '') + '</span>');
		} else {
			items.push('<span class="badge err">授权：<b>未授权</b></span>');
		}
		items.push('<span class="badge ' + (st.enabled ? 'ok' : 'warn') + '">门户：<b>' + (st.enabled ? '已开启' : '已关闭') + '</b></span>');
		items.push('<span class="badge ' + (st.cn_block ? 'warn' : '') + '">国内阻断：<b>' + (st.cn_block ? '已开启' : '已关闭') + '</b></span>');
		items.push('<span class="badge ' + (st.block_webrtc ? 'warn' : '') + '">WebRTC/STUN 阻断：<b>' + (st.block_webrtc ? '已开启' : '已关闭') + '</b></span>');
		items.push('<span class="badge">LAN：<b>' + esc(st.lan_ip || '') + '</b> (' + esc(st.lan_cidr || '') + ')</span>');
		items.push('<span class="badge">口令：<b>' + (st.token_bound || 0) + '</b> 已绑定 / <b>' + (st.token_unused || 0) + '</b> 未绑定</span>');
		items.push('<span class="badge">ACL 规则：<b>' + (st.acl_rules || 0) + '</b></span>');
		items.push('<span class="badge">v' + esc(st.version || '') + '</span>');
		$('badges').innerHTML = items.join('');
	}

	function renderNodes() {
		LISTS.nodes.last = -1;
		var nodes = (state.nodes || []).filter(function (n) {
			// 不把口令器自建的国内阻断分流节点（pw2cn_* / _shunt）当成可选节点
			return n.id && n.id.indexOf('pw2cn_') !== 0 && n.protocol !== '_shunt';
		});
		var p2 = (state.status || {}).passwall2 || {};
		var warn = $('pw2-warn');
		if (!p2.installed) {
			warn.style.display = '';
			warn.innerHTML = '未检测到 PassWall2（/etc/config/passwall2 不存在）。仍可生成口令与门户，但绑定后无法通过节点代理上网。请先安装并配置 PassWall2。';
		} else {
			warn.style.display = 'none';
		}
		if (!nodes.length) {
			$('node-list').innerHTML = '<div class="empty">PassWall2 中还没有节点，请先在 PassWall2 → 节点列表中导入节点。</div>';
			updateSelUI('nodes');
			return;
		}
		var html = ['<table><thead><tr>',
			'<th class="check-col"><input type="checkbox" id="node-check-all" title="全选/取消全选"></th>',
			'<th>节点</th><th>类型</th><th class="hide-sm">协议</th><th class="hide-sm">地址</th>',
			'</tr></thead><tbody>'];
		nodes.forEach(function (n) {
			var proto = n.direct ? '直连' : (n.protocol || '');
			html.push('<tr>',
				'<td class="check-col"><input type="checkbox" class="node-check" value="' + esc(n.id) + '"></td>',
				'<td><span class="node-name">' + esc(n.name || n.id) + '</span>' +
					(n.special && !n.direct ? '<span class="tag">特殊节点</span>' : '') +
					(n.direct ? '<span class="tag">不代理</span>' : '') + '</td>',
				'<td class="proto">' + esc(n.type || '—') + '</td>',
				'<td class="proto hide-sm">' + esc(proto) + '</td>',
				'<td class="proto hide-sm">' + esc(n.address || '') + (n.port ? ':' + esc(n.port) : '') + '</td>',
				'</tr>');
		});
		html.push('</tbody></table>');
		$('node-list').innerHTML = html.join('');
		updateSelUI('nodes');
	}

	function filteredTokens() {
		var fs = $('filter-state').value;
		var ft = ($('filter-text').value || '').trim().toLowerCase();
		return (state.tokens || []).filter(function (t) {
			if (fs && t.state !== fs) return false;
			if (!ft) return true;
			return (t.code || '').toLowerCase().indexOf(ft) >= 0 ||
				(t.mac || '').toLowerCase().indexOf(ft) >= 0 ||
				(t.node_name || '').toLowerCase().indexOf(ft) >= 0;
		});
	}

	function renderTokens() {
		var list = filteredTokens();
		LISTS.tokens.last = -1;
		if (!list.length) {
			$('token-list').innerHTML = '<div class="empty">暂无口令。请在上方选择节点并生成口令。</div>';
			updateSelUI('tokens');
			return;
		}
		var html = ['<table><thead><tr>',
			'<th class="check-col"><input type="checkbox" id="token-check-all" title="全选/取消全选"></th>',
			'<th style="width:96px">口令</th><th>节点</th><th style="width:86px">状态</th>',
			'<th class="hide-sm">绑定设备</th><th class="hide-sm">绑定时间</th><th class="hide-sm">到期</th>',
			'<th style="width:190px">操作</th></tr></thead><tbody>'];
		list.forEach(function (t) {
			var boundInfo = t.state === 'bound'
				? '<code>' + esc(t.mac || '') + '</code>' + (t.device_name ? '<div class="proto">' + esc(t.device_name) + '</div>' : (t.hostname ? '<div class="proto">' + esc(t.hostname) + '</div>' : ''))
				: '<span class="proto">—</span>';
			var act = [];
			act.push('<button class="btn ghost sm" data-act="copy" data-id="' + esc(t.id) + '" data-code="' + esc(t.code) + '">复制</button>');
			if (t.state === 'bound') {
				act.push('<button class="btn ghost sm" data-act="unbind" data-id="' + esc(t.id) + '">解绑</button>');
				act.push('<button class="btn ghost sm" data-act="extend" data-id="' + esc(t.id) + '">延长</button>');
			}
			act.push('<button class="btn danger sm" data-act="delete" data-id="' + esc(t.id) + '">删除</button>');
			html.push('<tr>',
				'<td class="check-col"><input type="checkbox" class="token-check" value="' + esc(t.id) + '"></td>',
				'<td><code>' + esc(t.code) + '</code></td>',
				'<td>' + esc(t.node_name || t.node_id || '') + '</td>',
				'<td>' + stateLabel(t) + '</td>',
				'<td class="hide-sm">' + boundInfo + '</td>',
				'<td class="hide-sm proto">' + fmtTime(t.bound_at) + '</td>',
				'<td class="hide-sm proto">' + (t.expires_at > 0 ? fmtTime(t.expires_at) : '永久') + '</td>',
				'<td class="ops">' + act.join(' ') + '</td>',
				'</tr>');
		});
		html.push('</tbody></table>');
		$('token-list').innerHTML = html.join('');
		updateSelUI('tokens');
	}

	function renderBindings() {
		var list = state.bound || [];
		LISTS.bound.last = -1;
		if (!list.length) {
			$('binding-list').innerHTML = '<div class="empty">还没有设备绑定口令。</div>';
			updateSelUI('bound');
			return;
		}
		var html = ['<table><thead><tr>',
			'<th class="check-col"><input type="checkbox" id="bind-check-all" title="全选/取消全选"></th>',
			'<th>设备</th><th>MAC</th><th class="hide-sm">IP</th><th>节点</th>',
			'<th class="hide-sm">绑定时间</th><th class="hide-sm">到期</th><th style="width:200px">操作</th>',
			'</tr></thead><tbody>'];
		list.forEach(function (b) {
			var name = b.display_name || b.hostname || '未知设备';
			var nameTag = b.device_name ? '<span class="tag">自定义</span>' : '';
			var autoHint = '';
			if (b.device_name && b.auto_name) {
				autoHint = '<div class="dev-auto">自动名称：' + esc(b.auto_name) + '</div>';
			}
			html.push('<tr>',
				'<td class="check-col"><input type="checkbox" class="bind-check" value="' + esc(b.id) + '"></td>',
				'<td class="bind-device">' +
					'<span class="dev-name">' + esc(name) + '</span>' + nameTag +
					'<div class="proto">口令 <code>' + esc(b.code) + '</code></div>' + autoHint +
					'<div class="ops" style="margin-top:4px">' +
						'<button class="btn ghost sm" data-bind-act="rename" data-id="' + esc(b.id) + '">改名</button>' +
					'</div>' +
				'</td>',
				'<td><code>' + esc(b.mac || '') + '</code></td>',
				'<td class="hide-sm proto">' + esc(b.ip || '—') + '</td>',
				'<td>' + esc(b.node_name || b.node_id || '') + '</td>',
				'<td class="hide-sm proto">' + fmtTime(b.bound_at) + '</td>',
				'<td class="hide-sm proto">' + (b.expires_at > 0 ? fmtTime(b.expires_at) : '永久') + '</td>',
				'<td class="ops"><button class="btn danger sm" data-bind-act="unbind" data-id="' + esc(b.id) + '" data-mac="' + esc(b.mac || '') + '">解绑</button></td>',
				'</tr>');
		});
		html.push('</tbody></table>');
		$('binding-list').innerHTML = html.join('');
		updateSelUI('bound');
	}

	function fillSettings() {
		var s = state.settings || {};
		$('set-enabled').value = s.enabled === false ? '0' : '1';
		$('set-cn-block').value = s.cn_block ? '1' : '0';
		var webrtcBox = $('set-block-webrtc');
		if (webrtcBox) webrtcBox.checked = !!s.block_webrtc;
		$('set-token-length').value = s.token_length || 6;
		$('set-default-validity').value = s.default_validity_min || 0;
		$('set-portal-title').value = s.portal_title || '网络口令绑定';
		$('set-portal-desc').value = s.portal_desc || '';
		$('set-portal-footer').value = s.portal_footer || '';
		$('set-whitelist').value = (s.whitelist || []).join('\n');
		var st = state.status || {};
		var p2 = st.passwall2 || {};
		$('settings-status').innerHTML = [
			'门户地址：<a class="portal-link" href="http://' + esc(st.lan_ip || '') + '/pw2token/" target="_blank">http://' + esc(st.lan_ip || '') + '/pw2token/</a>',
			'LAN 接口：<b>' + esc(st.lan_if || '') + '</b>　网关地址：<b>' + esc(st.lan_ip || '') + '</b>　网段：<b>' + esc(st.lan_cidr || '') + '</b>',
			'PassWall2：' + (p2.installed ? ('已安装' + (p2.running ? '、运行中' : '、未运行') + '，访问控制开关=' + esc(p2.acl_enable || '0') + '，全局节点=' + esc(p2.global_node || '—')) : '未安装'),
			'WebRTC/STUN 阻断：<b>' + (st.block_webrtc ? '已开启' : '已关闭') + '</b>' + (st.block_webrtc ? '（UDP ' + esc(st.block_webrtc_ports || '3478-3480、5349、19302-19303') + '）' : ''),
			'当前 ACL 规则（本工具）：<b>' + (st.acl_rules || 0) + '</b> 条'
		].join('<br>');
	}

	function renderAll() {
		renderBadges();
		renderNodes();
		renderTokens();
		renderBindings();
		fillSettings();
		renderLicense();
		renderLicenseBanner();
		updateAllSelUI();
	}

	/* ---------------- 数据加载 ---------------- */

	function loadAll() {
		return api('list').then(function (res) {
			state.tokens = res.tokens || [];
			state.bound = res.bound || [];
			state.settings = res.settings || {};
			state.nodes = res.nodes || [];
			return api('status');
		}).then(function (st) {
			state.status = st;
			state.license = st.license || null;
			applyEditionUI();
			renderAll();
		}).catch(function (err) {
			$('token-list').innerHTML = '<div class="empty">加载失败：' + esc(err.message) + '</div>';
			toast(err.message, 'err');
		});
	}

	function guard(fn) {
		return function (ev) {
			ev && ev.preventDefault && ev.preventDefault();
			Promise.resolve().then(fn).catch(function (err) { toast(err.message || String(err), 'err'); });
		};
	}

	/* ---------------- 改名（绑定设备） ---------------- */

	function findBound(id) {
		return (state.bound || []).filter(function (b) { return b.id === id; })[0] || null;
	}
	function findBindRow(id) {
		var rows = document.querySelectorAll('#binding-list tbody tr');
		for (var i = 0; i < rows.length; i++) {
			var cb = rows[i].querySelector('.bind-check');
			if (cb && cb.value === id) return rows[i];
		}
		return null;
	}
	function startBindRename(id) {
		var row = findBindRow(id);
		if (!row) return;
		var td = row.children[1]; // 第 2 列 = 设备
		if (!td || td.querySelector('.rename-input')) return;
		var b = findBound(id) || {};
		td.innerHTML = '<input class="rename-input" maxlength="64" placeholder="1~32 个字符" value="' + esc(b.device_name || '') + '">' +
			' <button class="btn sm" data-bind-act="rename-save" data-id="' + esc(id) + '">保存</button>' +
			' <button class="btn ghost sm" data-bind-act="rename-cancel" data-id="' + esc(id) + '">取消</button>' +
			'<div class="rename-tip">留空保存 = 恢复自动名称（DHCP 主机名 / 未知设备）</div>';
		var input = td.querySelector('.rename-input');
		if (input) { input.focus(); input.select(); }
	}
	function saveBindRename(id) {
		var row = findBindRow(id);
		if (!row) return Promise.resolve();
		var input = row.querySelector('.rename-input');
		var name = input ? input.value : '';
		return api('rename_binding', { id: id, name: name }).then(function (res) {
			var info = res.binding || {};
			toast('设备名已保存：' + (info.display_name || name), 'ok');
			return loadAll();
		});
	}

	/* ---------------- 事件 ---------------- */

	function selectedNodeIds() {
		return selectedValues('nodes');
	}

	$('btn-generate').addEventListener('click', guard(function () {
		var ids = selectedNodeIds();
		if (!ids.length) { toast('请先勾选节点'); return Promise.resolve(); }
		var count = parseInt($('gen-count').value, 10) || 1;
		var validity = parseInt($('gen-validity').value, 10) || 0;
		var btn = $('btn-generate');
		btn.disabled = true;
		return api('create', { nodes: ids.join(','), count: count, validity: validity }).then(function (res) {
			toast('已生成 ' + res.count + ' 个口令', 'ok');
			return loadAll();
		}).finally(function () { btn.disabled = false; });
	}));

	$('btn-sel-all').addEventListener('click', function () {
		var checks = rowsOf('nodes');
		var allChecked = checks.length > 0 && checks.every(function (c) { return c.checked; });
		checks.forEach(function (c) { c.checked = !allChecked; });
		LISTS.nodes.last = -1;
		updateSelUI('nodes');
	});

	$('filter-state').addEventListener('change', renderTokens);
	$('filter-text').addEventListener('input', renderTokens);
	$('btn-refresh-tokens').addEventListener('click', guard(loadAll));
	$('btn-refresh-bindings').addEventListener('click', guard(loadAll));
	$('btn-refresh-all').addEventListener('click', guard(loadAll));

	$('token-list').addEventListener('click', function (ev) {
		var btn = ev.target.closest('button[data-act]');
		if (!btn) return;
		var id = btn.getAttribute('data-id');
		var act = btn.getAttribute('data-act');
		Promise.resolve().then(function () {
			if (act === 'copy') {
				var code = btn.getAttribute('data-code') || '';
				if (navigator.clipboard && navigator.clipboard.writeText) {
					return navigator.clipboard.writeText(code).then(function () { toast('已复制口令 ' + code, 'ok'); });
				}
				window.prompt('复制口令', code);
				return;
			}
			if (act === 'unbind') {
				if (!confirm('确定解绑该口令绑定的设备？设备会被立即切断外网。')) return;
				return api('unbind', { ids: id }).then(function (res) { toast('已解绑 ' + res.count + ' 台设备', 'ok'); return loadAll(); });
			}
			if (act === 'delete') {
				if (!confirm('确定删除该口令？')) return;
				return api('delete', { ids: id }).then(function () { toast('已删除', 'ok'); return loadAll(); });
			}
			if (act === 'extend') {
				var minutes = window.prompt('延长多少分钟？（输入 0 表示改为永久）', '60');
				if (minutes == null) return;
				minutes = parseInt(minutes, 10);
				if (isNaN(minutes)) return;
				if (minutes === 0) return api('set_validity', { id: id, minutes: 0 }).then(function () { toast('已改为永久有效', 'ok'); return loadAll(); });
				return api('extend', { id: id, minutes: minutes }).then(function () { toast('已延长 ' + minutes + ' 分钟', 'ok'); return loadAll(); });
			}
		}).catch(function (err) { toast(err.message || String(err), 'err'); });
	});

	/* ---------------- 批量操作 ---------------- */

	$('btn-token-unbind').addEventListener('click', guard(function () {
		var ids = selectedValues('tokens');
		if (!ids.length) { toast('请先勾选口令'); return Promise.resolve(); }
		if (!confirm('确定批量解绑选中的 ' + ids.length + ' 条口令？解绑后这些设备会立即断网。')) return Promise.resolve();
		return api('unbind', { ids: ids.join(',') }).then(function (res) {
			toast('已批量解绑 ' + (res.count || 0) + ' 条口令', 'ok');
			return loadAll();
		});
	}));

	$('btn-token-delete').addEventListener('click', guard(function () {
		var ids = selectedValues('tokens');
		if (!ids.length) { toast('请先勾选口令'); return Promise.resolve(); }
		if (!confirm('确定批量删除选中的 ' + ids.length + ' 条口令？删除后无法恢复（已绑定的设备会同时失效）。')) return Promise.resolve();
		return api('delete', { ids: ids.join(',') }).then(function (res) {
			toast('已批量删除 ' + (res.count || 0) + ' 条口令', 'ok');
			return loadAll();
		});
	}));

	$('btn-batch-unbind').addEventListener('click', guard(function () {
		var ids = selectedValues('bound');
		if (!ids.length) { toast('请先勾选要解绑的设备'); return Promise.resolve(); }
		if (!confirm('确定批量解绑选中的 ' + ids.length + ' 台设备？\n解绑后这些设备会立即断网，需要重新输入口令。')) return Promise.resolve();
		return api('unbind_batch', { ids: ids.join(',') }).then(function (res) {
			toast('已批量解绑 ' + (res.count || 0) + ' 台设备', 'ok');
			return loadAll();
		});
	}));

	$('binding-list').addEventListener('click', function (ev) {
		var btn = ev.target.closest('button[data-bind-act]');
		if (!btn) return;
		var act = btn.getAttribute('data-bind-act');
		var id = btn.getAttribute('data-id');
		var mac = btn.getAttribute('data-mac');
		Promise.resolve().then(function () {
			if (act === 'rename') { startBindRename(id); return; }
			if (act === 'rename-cancel') { renderBindings(); return; }
			if (act === 'rename-save') { return saveBindRename(id); }
			if (act === 'unbind') {
				if (!confirm('确定解绑该设备？解绑后设备会立即断网，需要重新输入口令。')) return;
				return api('unbind_mac', { mac: mac }).then(function () {
					toast('已解绑', 'ok');
					return loadAll();
				});
			}
		}).catch(function (err) { toast(err.message || String(err), 'err'); });
	});

	// 改名输入框：Enter 保存 / Esc 取消
	$('binding-list').addEventListener('keydown', function (ev) {
		var el = ev.target;
		if (!el || !el.classList || !el.classList.contains('rename-input')) return;
		if (ev.key === 'Enter') {
			ev.preventDefault();
			var row = el.closest('tr');
			var save = row && row.querySelector('button[data-bind-act="rename-save"]');
			if (save) save.click();
		} else if (ev.key === 'Escape') {
			renderBindings();
		}
	});

	$('btn-save-settings').addEventListener('click', guard(function () {
		var data = {
			enabled: $('set-enabled').value,
			cn_block: $('set-cn-block').value,
			block_webrtc: ($('set-block-webrtc') && $('set-block-webrtc').checked) ? '1' : '0',
			token_length: $('set-token-length').value,
			default_validity_min: $('set-default-validity').value,
			portal_title: $('set-portal-title').value,
			portal_desc: $('set-portal-desc').value,
			portal_footer: $('set-portal-footer').value,
			whitelist: $('set-whitelist').value
		};
		return api('settings_save', data).then(function () {
			var extra = '';
			if (data.cn_block === '1') extra += '（国内阻断已开启，PassWall2 将短暂重启）';
			if (data.block_webrtc === '1') extra += '（WebRTC/STUN 阻断已开启）';
			toast('已保存并应用' + extra, 'ok');
			return loadAll();
		});
	}));

	$('btn-repair').addEventListener('click', guard(function () {
		return api('repair').then(function () { toast('已重建 ACL 与防火墙规则', 'ok'); return loadAll(); });
	}));

	$('btn-redetect').addEventListener('click', guard(function () {
		return api('redetect_lan').then(function (res) {
			var lan = res.lan || {};
			toast('已更新 LAN：' + (lan.ip || '') + ' / ' + (lan.cidr || ''), 'ok');
			return loadAll();
		});
	}));

	$('btn-restart-ps').addEventListener('click', guard(function () {
		if (!confirm('确定重启 PassWall2？已绑定设备会短暂断网。')) return Promise.resolve();
		return api('restart_passwall2').then(function () { toast('PassWall2 已重启', 'ok'); });
	}));

	/* ---------------- 标签页 ---------------- */

	document.querySelectorAll('.tab').forEach(function (tab) {
		tab.addEventListener('click', function () { activateTab(tab.getAttribute('data-tab')); });
	});
	$('btn-goto-license').addEventListener('click', function () { activateTab('license'); });

	/* ---------------- 授权：复制设备码 / 导入 / 宽限 ---------------- */

	$('btn-copy-device').addEventListener('click', function () {
		var L = licState();
		copyText(L.devicePretty || L.device || '', '设备码已复制：' + (L.devicePretty || ''));
	});

	$('lic-file').addEventListener('change', function () {
		var f = this.files && this.files[0];
		if (!f) return;
		var reader = new FileReader();
		reader.onload = function () { $('lic-code').value = String(reader.result || '').trim(); };
		reader.onerror = function () { toast('读取授权文件失败', 'err'); };
		reader.readAsText(f);
	});

	$('btn-license-activate').addEventListener('click', guard(function () {
		var code = ($('lic-code').value || '').trim();
		var file = $('lic-file').files && $('lic-file').files[0];
		if (!code && !file) { toast('请先粘贴授权码或选择 .lic 文件', 'err'); return Promise.resolve(); }
		renderImportBusy(true);
		function doActivate(text) {
			return api('license_activate', { code: text }).then(function (res) {
				toast(res.message || '授权已导入并生效', 'ok');
				$('lic-code').value = '';
				try { $('lic-file').value = ''; } catch (e) { /* ignore */ }
				return loadAll();
			}).finally(function () { renderImportBusy(false); });
		}
		if (code) return doActivate(code);
		return new Promise(function (resolve) {
			var reader = new FileReader();
			reader.onload = function () { resolve(String(reader.result || '').trim()); };
			reader.onerror = function () { resolve(''); };
			reader.readAsText(file);
		}).then(doActivate);
	}));

	$('btn-license-grace').addEventListener('click', guard(function () {
		if (!confirm('确认使用本期唯一一次 24 小时宽限？\n宽限期间口令器恢复可用，到期后仍会锁定。')) return Promise.resolve();
		return api('license_grace', {}).then(function (res) {
			toast(res.message || '已启用 24 小时宽限，请尽快续费', 'ok');
			return loadAll();
		});
	}));

	/* ---------------- 启动 ---------------- */

	document.addEventListener('DOMContentLoaded', function () {
		loadAll();
	});
	if (document.readyState === 'complete' || document.readyState === 'interactive') {
		loadAll();
	}
})();
