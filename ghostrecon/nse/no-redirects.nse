description = [[
Keeps nmap's HTTP scripts on the scanned host. http-security-headers follows redirects to
any host, and http-title follows them to sibling subdomains, which could leave the scope.
Libraries are shared between scripts, so replacing the functions here covers all of them.
]]
author = "GhostRecon"
license = "MIT"
categories = {"safe"}

local http = require "http"

for _, name in ipairs({"get", "head"}) do
  local original = http[name]
  http[name] = function(host, port, path, options)
    local copy = {}
    for key, value in pairs(options or {}) do copy[key] = value end
    copy.redirect_ok = false
    return original(host, port, path, copy)
  end
end

portrule = function() return false end
action = function() end
