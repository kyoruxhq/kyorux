local ttl = redis.call("ttl", KEYS[2])
if ARGV[4] == "grant" and ttl ~= -2 then
  redis.call("set", "kyorux_oidc:retired:" .. KEYS[2], "1", "EX", tonumber(ARGV[3]) + 1)
end
if ttl > tonumber(ARGV[3]) or ttl == -1 then
  redis.call("expire", KEYS[2], ARGV[3])
end
return redis.call("set", KEYS[1], ARGV[1], "EX", ARGV[2])
