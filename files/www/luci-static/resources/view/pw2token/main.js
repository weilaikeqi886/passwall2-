'use strict';
'require view';

return view.extend({
	render: function () {
		var luciBase = (typeof L !== 'undefined' && L.env && L.env.scriptname) ? L.env.scriptname : '/cgi-bin/luci';
		var src = '/pw2token/admin.html?v=3.0.0&luci=' + encodeURIComponent(luciBase);
		return E('div', { style: 'margin:-16px -16px 0 -16px;padding:0' }, [
			E('iframe', {
				src: src,
				style: 'width:100%;height:calc(100vh - 76px);min-height:760px;border:0;display:block;background:#f4f7fb'
			})
		]);
	},
	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
