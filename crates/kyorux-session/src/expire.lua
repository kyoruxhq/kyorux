local ttl = redis.call("ttl", KEYS[1])
if ARGV[2] == "grant" and ttl ~= -2 then
  redis.call("set", "kyorux_oidc:retired:" .. KEYS[1], "1", "EX", tonumber(ARGV[1]) + 1)
end
if ttl > tonumber(ARGV[1]) or ttl == -1 then
  return redis.call("expire", KEYS[1], ARGV[1])
end
return 0
