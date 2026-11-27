'use strict';
'require view';

/* PassWall2 口令器 在 LuCI「服务」菜单下的入口。
   真正的管理界面是独立单页应用 /pw2token/admin.html，
   这里用 iframe 嵌进来，并把 LuCI 基础路径传给它（用于调用接口）。 */
return view.extend({
	render: function () {
		var base = location.pathname.replace(/\/admin\/services\/pw2token.*$/, '');
		if (!base) base = '/cgi-bin/luci';
		var url = '/pw2token/admin.html?luci=' + encodeURIComponent(base) + '&v=0.5.2';
		return E('div', { style: 'margin:-6px -10px' }, [
			E('iframe', {
				src: url,
				style: 'width:100%;height:calc(100vh - 118px);min-height:560px;border:0;border-radius:10px;background:#f2f5fb;display:block',
				frameborder: '0'
			})
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
