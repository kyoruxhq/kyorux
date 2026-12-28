-- Initialize the bundled schemas as Kong's DB-less parser does.
require("kong.globalpatches")({ cli = true })
local conf = assert(require("kong.conf_loader")())
local global = require("kong.global")
_G.kong = global.new()
global.init_pdk(kong, conf)
local db = assert(require("kong.db").new(conf))
kong.db = db
assert(db.vaults:load_vault_schemas(conf.loaded_vaults))
assert(db.plugins:load_plugin_schemas(conf.loaded_plugins))
local dc = assert(require("kong.db.declarative").new_config(conf))

-- A foreign-reference validation error can make Kong's pretty printer
-- throw when it receives a userdata key. Observe the actual schema verdict.
local flatten = dc.schema.flatten
local schema_rejected
function dc.schema:flatten(config)
  local entities, errors, meta = flatten(self, config)
  schema_rejected = errors ~= nil
  return entities, errors, meta
end

local json = require("cjson")
for line in io.lines() do
  local input = json.decode(line)
  schema_rejected = false
  local ok, entities, err = pcall(dc.parse_string, dc, input.config, input.filename)
  local status
  if not ok and not schema_rejected then
    status = "parser error"
  elseif ok and entities then
    status = "valid"
  elseif type(err) == "string" and err:find("not enabled; add it to the 'plugins'", 1, true) then
    status = "plugin schema unavailable"
  else
    status = "invalid"
  end
  -- Report only the verdict. Kong diagnostics can include config values.
  print(json.encode({ id = input.id, status = status }))
end
