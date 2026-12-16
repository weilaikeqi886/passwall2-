'use strict';

/* PW2 口令器 V3 —— LuCI ucode 控制器（无并发覆盖）
 * 每次请求使用唯一临时文件（含时间+随机后缀），用完立即删除，彻底解决 V1/V2 并发请求串台问题。
 */

import * as fs from 'fs';

const MAX_BODY = 524288; // 支持一次粘贴导入数百条节点/订阅文本

let req_seq = 0;

function unique_tag() {
	req_seq = req_seq + 1;
	let t = time();
	let r = '';
	let f = fs.open('/dev/urandom', 'r');
	if (f) {
		let b = f.read(4);
		f.close();
		if (b) {
			for (let i = 0; i < length(b); i++) {
				r += sprintf('%02x', ord(b, i));
			}
		}
	}
	return sprintf('%d_%d_%s', t, req_seq, r);
}

return {
	action_api: function () {
		let body = http.content() ?? '{}';
		if (length(body) > MAX_BODY) {
			http.prepare_content('application/json; charset=UTF-8');
			http.write('{"ok":false,"error":"请求体过大（上限 512KB）"}');
			return;
		}

		let tag = unique_tag();
		let req_file = '/tmp/pw2t-req-' + tag + '.json';
		let resp_file = '/tmp/pw2t-resp-' + tag + '.json';
		let err_file = '/tmp/pw2t-err-' + tag + '.log';

		fs.writefile(req_file, body);
		system(sprintf('lua /usr/share/pw2token/api.lua %s >%s 2>%s', req_file, resp_file, err_file));

		let resp = fs.readfile(resp_file);
		let errmsg = fs.readfile(err_file);

		fs.unlink(req_file);
		fs.unlink(resp_file);
		fs.unlink(err_file);

		if (resp == null || length(resp) == 0) {
			let detail = (errmsg && length(errmsg) > 0) ? substr(trim(errmsg), 0, 200) : '后端接口无响应';
			resp = sprintf('{"ok":false,"error":%J}', detail);
		}

		http.prepare_content('application/json; charset=UTF-8');
		http.write(resp);
	}
};
