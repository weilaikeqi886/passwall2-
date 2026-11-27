-- 测试用最小桩：真实环境用 LuCI 的 luci.jsonc。
-- license_gate 测试覆盖了 core.load / core.save（内存 state），不会真的解析 JSON。
local M = {}
function M.parse() return nil end
function M.stringify() return "{}" end
return M
