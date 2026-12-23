#!/bin/sh
set -e

# POC: no crAPI token any more (identity comes from the gateway), so no JWKS.
java -jar /app/identity-service-1.0-SNAPSHOT.jar

exec "$@"
