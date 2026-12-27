"""Database dumps a stack's backup can run first, for a copy a database can be restored from.

Copying a running database's files gives files from different moments, which
the database may refuse or silently get wrong. A dump is the database's own
consistent export, made inside its container while it runs. Each profile is
a fixed command; the credentials come from the container's own environment,
in the variables its image documents (POSTGRES_USER, MYSQL_ROOT_PASSWORD and
so on), so nothing typed in KVM Edge reaches a shell.
"""

import re

PROFILES = {
    "postgres": {
        "label": "PostgreSQL (pg_dumpall)", "extension": "sql", "images": ("postgres", "postgis", "timescaledb"),
        "argv": ["sh", "-c", 'exec pg_dumpall --clean --if-exists -U "${POSTGRES_USER:-postgres}"'],
    },
    "mysql": {
        "label": "MySQL or MariaDB (mysqldump)", "extension": "sql", "images": ("mysql", "mariadb", "percona"),
        "argv": ["sh", "-c", 'export MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}"; '
                             "set -- --all-databases --single-transaction --routines --events -uroot; "
                             'if command -v mariadb-dump >/dev/null 2>&1; then exec mariadb-dump "$@"; fi; '
                             'exec mysqldump "$@"'],
    },
    "mongodb": {
        "label": "MongoDB (mongodump)", "extension": "archive", "images": ("mongo",),
        "argv": ["sh", "-c", 'exec mongodump --archive --quiet ${MONGO_INITDB_ROOT_USERNAME:+--username '
                             '"$MONGO_INITDB_ROOT_USERNAME" --password "$MONGO_INITDB_ROOT_PASSWORD" '
                             "--authenticationDatabase admin}"],
    },
    # Redis writes its snapshot into its own volume, which is then copied with the stack's volumes.
    "redis": {
        "label": "Redis (SAVE, then its volume is copied)", "extension": None, "images": ("redis", "valkey"),
        "argv": ["sh", "-c", 'exec redis-cli ${REDIS_PASSWORD:+-a "$REDIS_PASSWORD" --no-auth-warning} SAVE'],
    },
}
MAX_DUMPS = 10


def repository(image):
    """`postgres` from `docker.io/library/postgres:16-alpine@sha256:…`."""
    name = (image or "").split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    return re.split(r":", last, maxsplit=1)[0].lower()


def suggest(image):
    """The profile for an image, by its repository's name, or None."""
    found = repository(image)
    return next((key for key, profile in PROFILES.items() if any(found == item or found.startswith(item + "-")
                                                                 for item in profile["images"])), None)


def public():
    return {key: {"label": profile["label"], "file": bool(profile["extension"])} for key, profile in PROFILES.items()}
