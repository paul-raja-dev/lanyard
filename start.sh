#!/bin/sh
set -e

KEY_ID="${ACTIVE_KEY_ID:-auth-key-1}"
KEYS_DIR="${KEYS_DIR:-keys}"

# Ensure RSA signing keypair exists (persisted on Railway volume /app/keys)
if [ ! -f "${KEYS_DIR}/${KEY_ID}.private.pem" ]; then
  echo "Generating RSA keypair for kid=${KEY_ID} in ${KEYS_DIR}..."
  python scripts/generate_keys.py --kid "${KEY_ID}" --keys-dir "${KEYS_DIR}"
fi

# Run database migrations
alembic upgrade head

# Start server on Railway's injected $PORT (default 8000 for local Docker)
exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}"
