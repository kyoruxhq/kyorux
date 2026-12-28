ALTER TABLE IF EXISTS ONLY "upstreams" ALTER "ws_id" SET DEFAULT NULL;

ALTER TABLE IF EXISTS ONLY "targets" ALTER "ws_id" SET DEFAULT NULL;

ALTER TABLE IF EXISTS ONLY "consumers" ALTER "ws_id" SET DEFAULT NULL;

ALTER TABLE IF EXISTS ONLY "certificates" ALTER "ws_id" SET DEFAULT NULL;

ALTER TABLE IF EXISTS ONLY "snis" ALTER "ws_id" SET DEFAULT NULL;

ALTER TABLE IF EXISTS ONLY "services" ALTER "ws_id" SET DEFAULT NULL;

ALTER TABLE IF EXISTS ONLY "routes" ALTER "ws_id" SET DEFAULT NULL;

UPDATE "plugins"
        SET cache_key = CONCAT(cache_key, ':',
                               (SELECT id FROM workspaces WHERE name = 'default'))
        WHERE cache_key LIKE '%:';

ALTER TABLE IF EXISTS ONLY "plugins" ALTER "ws_id" SET DEFAULT NULL;
