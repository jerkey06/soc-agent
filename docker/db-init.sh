#!/bin/sh
# Inicializa el usuario de la aplicación. El rol anterior permite restaurar ACL históricas.
set -eu
psql -v ON_ERROR_STOP=1 -v pw="$VIGIL_APP_PASSWORD" -v app_user="$VIGIL_DB_APP_USER" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE ROLE soc_app NOLOGIN;
CREATE ROLE vigil_app NOLOGIN;
CREATE ROLE :"app_user" LOGIN PASSWORD :'pw' IN ROLE vigil_app;
SQL
