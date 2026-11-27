'use strict';

/* PassWall2 口令器 —— LuCI 函数接口
 * POST /cgi-bin/luci/admin/services/pw2token/api
 * 请求体为 JSON，转交给 Lua 后端处理并原样返回 JSON 结果。
 */

import * as fs from 'fs';

const MAX_BODY = 65536;

return {
	action_api: function () {
		let body = http.content() ?? '{}';

		if (length(body) > MAX_BODY) {
			http.prepare_content('application/json; charset=UTF-8');
			http.write('{"ok":false,"error":"请求体过大"}');
			return;
		}

		fs.writefile('/tmp/pw2token-req.json', body);
		system('lua /usr/share/pw2token/api.lua /tmp/pw2token-req.json >/tmp/pw2token-resp.json 2>/tmp/pw2token-api.err');

		let resp = fs.readfile('/tmp/pw2token-resp.json');

		if (resp == null || length(resp) == 0) {
			resp = '{"ok":false,"error":"后端接口无响应"}';
		}

		http.prepare_content('application/json; charset=UTF-8');
		http.write(resp);
	}
};
