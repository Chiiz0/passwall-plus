local nixio = require "nixio"

local ok, _, message = nixio.setgid(tonumber(arg[1]))
if not ok then
    io.stderr:write("Cannot set worker group: ", message, "\n")
    os.exit(1)
end
local _, _, err = nixio.execp(unpack(arg, 2))
io.stderr:write("Cannot start ", arg[2], ": ", err, "\n")
os.exit(127)
