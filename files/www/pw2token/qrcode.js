/* PW2 口令器 V3 —— 离线纯前端 QR Code 生成器 (ISO/IEC 18004, Byte Mode, EC Level M, V1-V6) */
(function (root) {
	'use strict';

	// GF(256) 对数与反对数表 (本原多项式 x^8 + x^4 + x^3 + x^2 + 1 = 0x11d)
	var EXP = new Array(512), LOG = new Array(256);
	(function () {
		var x = 1;
		for (var i = 0; i < 255; i++) {
			EXP[i] = x;
			LOG[x] = i;
			x <<= 1;
			if (x & 0x100) x ^= 0x11d;
		}
		for (var j = 255; j < 512; j++) EXP[j] = EXP[j - 255];
	})();

	function gfMul(a, b) {
		return (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]];
	}

	function rsPoly(ecLen) {
		var p = [1];
		for (var i = 0; i < ecLen; i++) {
			var next = new Array(p.length + 1);
			for (var k = 0; k < next.length; k++) next[k] = 0;
			var root = EXP[i];
			for (var j = 0; j < p.length; j++) {
				next[j] ^= p[j];
				next[j + 1] ^= gfMul(p[j], root);
			}
			p = next;
		}
		return p;
	}

	function rsEncode(data, ecLen) {
		var gen = rsPoly(ecLen);
		var rem = new Array(ecLen);
		for (var i = 0; i < ecLen; i++) rem[i] = 0;
		for (var d = 0; d < data.length; d++) {
			var factor = data[d] ^ rem[0];
			rem.shift();
			rem.push(0);
			if (factor !== 0) {
				for (var j = 0; j < ecLen; j++) {
					rem[j] ^= gfMul(gen[j + 1], factor);
				}
			}
		}
		return rem;
	}

	// 版本 1~6, 纠错等级 M (15%) 参数表: [version, totalDataBytes, ecPerBlock, blocks, alignCoords]
	var VERSIONS = [
		{ v: 1, data: 16,  ec: 10, blocks: 1, align: [] },
		{ v: 2, data: 28,  ec: 16, blocks: 1, align: [6, 18] },
		{ v: 3, data: 44,  ec: 26, blocks: 1, align: [6, 22] },
		{ v: 4, data: 64,  ec: 18, blocks: 2, align: [6, 26] },
		{ v: 5, data: 86,  ec: 24, blocks: 2, align: [6, 30] },
		{ v: 6, data: 108, ec: 16, blocks: 4, align: [6, 34] }
	];

	function utf8Bytes(str) {
		var s = unescape(encodeURIComponent(String(str || '')));
		var out = [];
		for (var i = 0; i < s.length; i++) out.push(s.charCodeAt(i) & 0xff);
		return out;
	}

	function encodeCodewords(bytes) {
		var spec = null;
		for (var i = 0; i < VERSIONS.length; i++) {
			// Byte mode: 4 bit mode + 8 bit len + 8*N bits + 4 bit term <= data*8
			if (bytes.length + 2 <= VERSIONS[i].data) { spec = VERSIONS[i]; break; }
		}
		if (!spec) throw new Error('QR 内容过长');

		var bits = [];
		function pushBits(val, len) {
			for (var b = len - 1; b >= 0; b--) bits.push((val >>> b) & 1);
		}
		pushBits(4, 4);               // Byte mode indicator (0100)
		pushBits(bytes.length, 8);    // Char count (V1-V9 Byte mode = 8 bits)
		for (var k = 0; k < bytes.length; k++) pushBits(bytes[k], 8);
		var maxBits = spec.data * 8;
		var term = Math.min(4, maxBits - bits.length);
		for (var t = 0; t < term; t++) bits.push(0);
		while (bits.length % 8 !== 0) bits.push(0);

		var codewords = [];
		for (var c = 0; c < bits.length; c += 8) {
			var v = 0;
			for (var j = 0; j < 8; j++) v = (v << 1) | bits[c + j];
			codewords.push(v);
		}
		var pad = [0xec, 0x11], pi = 0;
		while (codewords.length < spec.data) {
			codewords.push(pad[pi++ % 2]);
		}

		// 分块 RS 编码并交织 (V1-V6 M 级均为等长块)
		var blkDataLen = spec.data / spec.blocks;
		var dBlocks = [], eBlocks = [];
		for (var b = 0; b < spec.blocks; b++) {
			var slice = codewords.slice(b * blkDataLen, (b + 1) * blkDataLen);
			dBlocks.push(slice);
			eBlocks.push(rsEncode(slice, spec.ec));
		}
		var finalCw = [];
		for (var x = 0; x < blkDataLen; x++) {
			for (var bi = 0; bi < spec.blocks; bi++) finalCw.push(dBlocks[bi][x]);
		}
		for (var y = 0; y < spec.ec; y++) {
			for (var bj = 0; bj < spec.blocks; bj++) finalCw.push(eBlocks[bj][y]);
		}
		return { spec: spec, codewords: finalCw };
	}

	function formatBits(mask) {
		// EC Level M = 00 -> 5-bit data = (0 << 3) | mask
		var data = mask & 7;
		var rem = data << 10;
		for (var i = 14; i >= 10; i--) {
			if (rem & (1 << i)) rem ^= (0x537 << (i - 10));
		}
		return ((data << 10) | rem) ^ 0x5412;
	}

	function buildMatrix(text) {
		var enc = encodeCodewords(utf8Bytes(text));
		var spec = enc.spec, N = spec.v * 4 + 17;
		var mat = [], isFunc = [];
		for (var r = 0; r < N; r++) {
			mat[r] = new Array(N);
			isFunc[r] = new Array(N);
			for (var c = 0; c < N; c++) { mat[r][c] = 0; isFunc[r][c] = false; }
		}

		function setFunc(r, c, dark) {
			if (r < 0 || c < 0 || r >= N || c >= N) return;
			mat[r][c] = dark ? 1 : 0;
			isFunc[r][c] = true;
		}

		// 1) Finder patterns + separators
		function drawFinder(r0, c0) {
			for (var dr = -1; dr <= 7; dr++) {
				for (var dc = -1; dc <= 7; dc++) {
					var r = r0 + dr, c = c0 + dc;
					if (r < 0 || c < 0 || r >= N || c >= N) continue;
					var inBox = (dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6);
					var dark = inBox && (
						dr === 0 || dr === 6 || dc === 0 || dc === 6 ||
						(dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
					);
					setFunc(r, c, dark);
				}
			}
		}
		drawFinder(0, 0);
		drawFinder(0, N - 7);
		drawFinder(N - 7, 0);

		// 2) Timing patterns
		for (var i = 8; i < N - 8; i++) {
			setFunc(6, i, (i % 2) === 0);
			setFunc(i, 6, (i % 2) === 0);
		}

		// 3) Alignment patterns
		var al = spec.align;
		for (var ai = 0; ai < al.length; ai++) {
			for (var aj = 0; aj < al.length; aj++) {
				var ar = al[ai], ac = al[aj];
				if ((ar === 6 && ac === 6) || (ar === 6 && ac === N - 7) || (ar === N - 7 && ac === 6)) continue;
				for (var dr2 = -2; dr2 <= 2; dr2++) {
					for (var dc2 = -2; dc2 <= 2; dc2++) {
						var d2 = Math.max(Math.abs(dr2), Math.abs(dc2));
						setFunc(ar + dr2, ac + dc2, d2 !== 1);
					}
				}
			}
		}

		// 4) Reserve format info + dark module
		for (var f = 0; f <= 8; f++) {
			if (f !== 6) {
				setFunc(8, f, false);
				setFunc(f, 8, false);
			}
		}
		for (var f2 = N - 8; f2 < N; f2++) {
			setFunc(8, f2, false);
			setFunc(f2, 8, false);
		}
		setFunc(N - 8, 8, true);

		// 5) Place data bits (zig-zag upward/downward, skipping col 6)
		var cw = enc.codewords, bitIdx = 0, totalBits = cw.length * 8;
		var dirUp = true;
		for (var col = N - 1; col >= 1; col -= 2) {
			if (col === 6) col = 5;
			for (var step = 0; step < N; step++) {
				var row = dirUp ? (N - 1 - step) : step;
				for (var dx = 0; dx < 2; dx++) {
					var cc = col - dx;
					if (!isFunc[row][cc]) {
						var bit = 0;
						if (bitIdx < totalBits) {
							bit = (cw[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
							bitIdx++;
						}
						mat[row][cc] = bit;
					}
				}
			}
			dirUp = !dirUp;
		}

		// 6) Try all 8 masks and pick lowest penalty
		function maskCond(m, r, c) {
			switch (m) {
				case 0: return (r + c) % 2 === 0;
				case 1: return r % 2 === 0;
				case 2: return c % 3 === 0;
				case 3: return (r + c) % 3 === 0;
				case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
				case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
				case 6: return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
				default: return (((r + c) % 2 + (r * c) % 3) % 2) === 0;
			}
		}

		function applyFormat(grid, m) {
			var fb = formatBits(m);
			for (var k = 0; k <= 5; k++) grid[8][k] = (fb >>> (14 - k)) & 1;
			grid[8][7] = (fb >>> 8) & 1;
			grid[8][8] = (fb >>> 7) & 1;
			grid[7][8] = (fb >>> 6) & 1;
			for (var k2 = 0; k2 <= 5; k2++) grid[5 - k2][8] = (fb >>> (5 - k2)) & 1;
			for (var k3 = 0; k3 < 8; k3++) grid[8][N - 1 - k3] = (fb >>> k3) & 1;
			for (var k4 = 0; k4 < 7; k4++) grid[N - 1 - k4][8] = (fb >>> (14 - k4)) & 1;
		}

		function penalty(g) {
			var score = 0, darkCount = 0;
			for (var r = 0; r < N; r++) {
				var runR = 1, runC = 1;
				for (var c = 0; c < N; c++) {
					if (g[r][c]) darkCount++;
					if (c > 0) {
						if (g[r][c] === g[r][c - 1]) runR++;
						else { if (runR >= 5) score += 3 + (runR - 5); runR = 1; }
						if (g[c][r] === g[c - 1][r]) runC++;
						else { if (runC >= 5) score += 3 + (runC - 5); runC = 1; }
					}
					if (r < N - 1 && c < N - 1) {
						var v = g[r][c];
						if (v === g[r][c + 1] && v === g[r + 1][c] && v === g[r + 1][c + 1]) score += 3;
					}
				}
				if (runR >= 5) score += 3 + (runR - 5);
				if (runC >= 5) score += 3 + (runC - 5);
			}
			var pct = Math.abs(darkCount * 100 / (N * N) - 50);
			score += Math.floor(pct / 5) * 10;
			return score;
		}

		var best = null, bestScore = 1e9;
		for (var m = 0; m < 8; m++) {
			var g = [];
			for (var r2 = 0; r2 < N; r2++) {
				g[r2] = new Array(N);
				for (var c2 = 0; c2 < N; c2++) {
					var bit2 = mat[r2][c2];
					g[r2][c2] = (!isFunc[r2][c2] && maskCond(m, r2, c2)) ? (bit2 ^ 1) : bit2;
				}
			}
			applyFormat(g, m);
			var sc = penalty(g);
			if (sc < bestScore) { bestScore = sc; best = g; }
		}
		return best;
	}

	function toSVG(text, sizePx) {
		var g = buildMatrix(text);
		var N = g.length, quiet = 4, total = N + quiet * 2;
		var sz = sizePx || 220;
		var paths = [];
		for (var r = 0; r < N; r++) {
			for (var c = 0; c < N; c++) {
				if (g[r][c]) {
					paths.push('M' + (c + quiet) + ',' + (r + quiet) + 'h1v1h-1z');
				}
			}
		}
		return '<svg xmlns="http://www.w3.org/2000/svg" width="' + sz + '" height="' + sz
			+ '" viewBox="0 0 ' + total + ' ' + total + '" shape-rendering="crispEdges">'
			+ '<rect width="100%" height="100%" fill="#ffffff"/>'
			+ '<path fill="#0b1220" d="' + paths.join('') + '"/>'
			+ '</svg>';
	}

	root.PW2QR = { buildMatrix: buildMatrix, toSVG: toSVG };
})(window);
