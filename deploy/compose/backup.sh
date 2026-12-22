#!/bin/sh
# Nightly logical backup of the ScopeGuard database (audit chain included).
# Restore: see docs/OPERATIONS.md. Copy /backups off the VM (the customer's backup system, S3, tape).
set -eu
while true; do
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  f="/backups/scopeguard-$ts.dump"
  if pg_dump --format=custom --file="$f.part"; then
    mv "$f.part" "$f"
    sha256sum "$f" > "$f.sha256"
    echo "backup ok: $f ($(du -h "$f" | cut -f1))"
  else
    rm -f "$f.part"
    echo "backup FAILED at $ts" >&2
  fi
  find /backups -name 'scopeguard-*.dump*' -mtime +"$BACKUP_KEEP_DAYS" -delete
  sleep "$BACKUP_INTERVAL_SECONDS"
done
