local value = redis.call("get", KEYS[1])
if value then
  local ttl = redis.call("ttl", KEYS[1])
  if ttl > tonumber(ARGV[3]) and ttl < tonumber(ARGV[2])
     and redis.call("exists", "kyorux_oidc:retired:" .. KEYS[1]) == 0 then
    redis.pcall("expire", KEYS[1], ARGV[1])
  end
end
return value
