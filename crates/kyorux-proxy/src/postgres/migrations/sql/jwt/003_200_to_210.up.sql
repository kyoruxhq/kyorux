-- Add ws_id to jwt_secrets, populating all of them with the default workspace id
        DO $$
        BEGIN
          EXECUTE format('ALTER TABLE IF EXISTS ONLY "jwt_secrets" ADD "ws_id" UUID REFERENCES "workspaces" ("id") DEFAULT %L',
                         (SELECT "id" FROM "workspaces" WHERE "name" = 'default'));
        EXCEPTION WHEN DUPLICATE_COLUMN THEN
          -- Do nothing, accept existing state
        END;
        $$;


      

        -- Ensure (id, ws_id) pair is unique
        DO $$
        BEGIN
          ALTER TABLE IF EXISTS ONLY "jwt_secrets" ADD CONSTRAINT "jwt_secrets_id_ws_id_unique" UNIQUE ("id", "ws_id");
        EXCEPTION WHEN DUPLICATE_TABLE THEN
          -- Do nothing, accept existing state
        END$$;

      

          -- Update foreign key relationship
          ALTER TABLE IF EXISTS ONLY "jwt_secrets" DROP CONSTRAINT IF EXISTS "jwt_secrets_consumer_id_fkey";

          DO $$
          BEGIN
            ALTER TABLE IF EXISTS ONLY "jwt_secrets"
                        ADD CONSTRAINT "jwt_secrets_consumer_id_fkey"
                           FOREIGN KEY ("consumer_id", "ws_id")
                            REFERENCES consumers("id", "ws_id") ON DELETE CASCADE;
          EXCEPTION WHEN DUPLICATE_OBJECT THEN
            -- Do nothing, accept existing state
          END$$;

      

          -- Make 'jwt_secrets.key' unique per workspace
          ALTER TABLE IF EXISTS ONLY "jwt_secrets" DROP CONSTRAINT IF EXISTS "jwt_secrets_key_key";

          -- Ensure (ws_id, key) pair is unique
          DO $$
          BEGIN
            ALTER TABLE IF EXISTS ONLY "jwt_secrets" ADD CONSTRAINT "jwt_secrets_ws_id_key_unique" UNIQUE ("ws_id", "key");
          EXCEPTION WHEN DUPLICATE_TABLE THEN
            -- Do nothing, accept existing state
          END$$;
