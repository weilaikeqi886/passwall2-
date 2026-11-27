-- 测试用最小桩：真实环境用 nixio.fs（路由器）。
-- license_gate 测试覆盖了 core.load / core.save / apply 相关系统操作，不会真的读写文件。
local M = {}
function M.access() return nil end
function M.stat() return nil end
return M
