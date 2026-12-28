-- Run with resty in the Kyorux 1.0.2 image. Only the test controls time and randomness.
local json = require "cjson.safe"
local utils = require "resty.session.utils"
local port = assert(tonumber(arg[1]))
local now, index = 1700000000, 0
ngx.time = function() return now end
utils.rand_bytes = function(n) return string.rep(string.char(index), n) end
require("resty.openssl.rand").bytes = utils.rand_bytes
local session = require "resty.session"
assert(session._VERSION == "4.2.0" and not utils.is_fips_mode())
local login = require "kong.plugins.kyorux-oidc.login"
local redis = require("resty.redis"):new()
assert(redis:connect("127.0.0.1", port))
local secret = string.rep("s", 32)
local conf = {
  issuer = "https://idp.test", client_id = "web", allowed_algs = {"RS256", "ES256"},
  ssl_verify = true, leeway = 60, pkce = true, session_cookie_name = "kyorux",
  session_idle_timeout = 900, session_absolute_timeout = 86400,
  session_cookie_secure = true, session_cookie_samesite = "Lax",
  redis = {host = "127.0.0.1", port = port, timeout = 1000, database = 0},
}
local input
if arg[2] then
  input = assert(json.decode(assert(io.open(arg[2])):read("*a")))
end

local function emit(record)
  io.write(assert(json.encode(record)), "\n")
end

local function open(config, cookies)
  local vars = {}
  for _, cookie in ipairs(cookies) do
    local name, value = cookie:match("^([^=]+)=([^;]+)")
    vars["cookie_" .. name] = value
  end
  session.__set_ngx_var(vars)
  local s = session.new(config)
  assert(s:open())
  return s
end

local function vector(storage, kind, value, threshold)
  index = index + 1
  conf.session_storage = storage
  local cfg = (kind == "g" and login._grant_config or login._session_config)(conf, secret)
  if kind == "p" then
    cfg.cookie_name = cfg.cookie_name .. "_login"
    cfg.audience = "kyorux-oidc-login|" .. cfg.audience
    cfg.idling_timeout, cfg.rolling_timeout, cfg.absolute_timeout = 300, 300, 300
  end
  cfg.compression_threshold = threshold
  if input then
    cfg.secret, cfg.secret_fallbacks = string.rep("x", 32), {secret}
    local s = open(cfg, input[index])
    local data = s:get(kind)
    assert((data.lid or data.at or data[1].state) == value)
    return
  end
  local headers = {}
  session.__set_ngx_header(headers)
  local s = session.new(cfg)
  s:set(kind, kind == "u" and {lid = value} or kind == "g" and {at = value} or {{state = value}})
  assert(s:save())
  local cookies = headers["Set-Cookie"]
  if type(cookies) == "string" then cookies = {cookies} end
  local row = {cookies = cookies, kind = kind, threshold = threshold}
  if storage == "redis" then
    row.key = cfg.cookie_name .. ":" .. utils.encode_base64url(utils.rand_bytes(32))
    row.record = assert(redis:get(row.key))
    assert(type(row.record) == "string")
  end
  local opened = open(cfg, cookies)
  local data = opened:get(kind)
  assert((data.lid or data.at or data[1].state) == value)
  if kind == "u" then
    now = now + 95
    assert(opened:touch())
    row.touch = headers["Set-Cookie"]
    -- Rotate with a different SID and a nonzero rolling offset.
    now, index = now + 2615, index + 20
    assert(opened:save())
    row.rolled = headers["Set-Cookie"]
    now, index = now - 2710, index - 20
  end
  emit(row)
end

local noise = {}
for i = 1, 120 do
  noise[i] = require("resty.string").to_hex(utils.sha256(tostring(i)))
end
for _, storage in ipairs({"cookie", "redis"}) do
  vector(storage, "u", "login/one", 1024)
  vector(storage, "g", string.rep("a", 4800), 0)
  vector(storage, "g", string.rep("b", 4800), 1024)
  vector(storage, "g", table.concat(noise), 1024)
end
vector("cookie", "p", "pending", 1024)

local audience = login._session_config(conf, secret).audience
for _, aad in ipairs({"kyorux-oidc login id|" .. audience, "refreshed|test"}) do
  index = index + 1
  if input then
    local raw = input[index]
    if index == 10 then
      local name, sealed = raw:match("^([^=]+)=([^;]+); Path=/; HttpOnly; Secure; SameSite=Lax$")
      assert(name == login._cookie_name(conf) .. "_lid")
      raw = sealed
    end
    local data = assert(login._unseal({string.rep("x", 32), secret}, raw, aad))
    assert(data.lid == "example" and (index ~= 10 or data.dl == now + 300))
  else
    local data = {lid = "example"}
    if index == 10 then data.dl = now + 300 end
    emit({sealed = assert(login._seal(secret, data, aad))})
  end
end
if input then
  print("Lua opened all " .. index .. " Rust vectors")
end
