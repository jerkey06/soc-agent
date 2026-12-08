#!/bin/sh
# Primer arranque de la base (docker-entrypoint-initdb.d): crea el usuario con el que se
# conecta la aplicación. Los permisos de soc_app los da la migración 0002.
set -eu
psql -v ON_ERROR_STOP=1 -v pw="$SOC_APP_PASSWORD" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE ROLE soc_app NOLOGIN;
CREATE ROLE soc_app_user LOGIN PASSWORD :'pw' IN ROLE soc_app;
SQL
