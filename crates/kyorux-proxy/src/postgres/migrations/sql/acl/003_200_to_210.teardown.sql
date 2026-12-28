UPDATE "acls"
        SET cache_key = CONCAT(cache_key, ':',
                               (SELECT id FROM workspaces WHERE name = 'default'))
        WHERE cache_key LIKE '%:';

ALTER TABLE IF EXISTS ONLY "acls" ALTER "ws_id" SET DEFAULT NULL;
