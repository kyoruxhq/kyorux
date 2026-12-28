-- Deterministic substitute for the reference test's external secret provider.
local initialized = false

local function init()
  initialized = true
end

local function get(conf, resource, version)
  assert(initialized)
  if resource == "session-secret" then
    return "top-secret-value"
  end
  if resource == "session" then
    if conf.prefix == "TEST_" and version == 2 then
      return '{"key":"top-secret-value"}', nil, 60
    end
  end
  return nil, "missing secret"
end

return { VERSION = "1.0.0", init = init, get = get }
