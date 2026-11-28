-- Keep a concrete standby only when the configured primary can use it.
local M = {}

local function kind(cursor, config, id)
	if not id or id == "" or cursor:get(config, id) ~= "nodes" then return end
	local core = cursor:get(config, id, "type")
	local protocol = cursor:get(config, id, "protocol") or ""
	if core and core ~= "" and protocol:sub(1, 1) ~= "_" then
		return core == "OpenVPN" and "openvpn" or "normal"
	end
end

function M.compatible(cursor, config, primary, backup)
	if primary == backup then return false end
	local family = kind(cursor, config, primary)
	return family ~= nil and family == kind(cursor, config, backup)
end

function M.reconcile(cursor, config, section)
	local backup = cursor:get(config, section, "backup_node")
	if backup and not M.compatible(cursor, config, cursor:get(config, section, "node"), backup) then
		cursor:delete(config, section, "backup_node")
	end
end

return M
