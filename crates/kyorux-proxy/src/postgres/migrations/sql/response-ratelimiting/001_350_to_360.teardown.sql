DO $$
          BEGIN
            UPDATE plugins
            SET config =
              config::jsonb
                - 'redis_host'
                - 'redis_port'
                - 'redis_password'
                - 'redis_username'
                - 'redis_ssl'
                - 'redis_ssl_verify'
                - 'redis_server_name'
                - 'redis_timeout'
                - 'redis_database'
            WHERE name = 'response-ratelimiting';
          EXCEPTION WHEN UNDEFINED_COLUMN OR UNDEFINED_TABLE THEN
            -- Do nothing, accept existing state
          END$$;
