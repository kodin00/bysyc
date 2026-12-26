#!/bin/sh
# Create .env with random secrets, or add the ones an existing .env is missing.
# Values that are already set stay as they are, so it is safe to run again.
#
#   deploy/init-env.sh [file]     (default: .env in the repo root)
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
file=${1:-$root/.env}
umask 077
[ -e "$file" ] || cp "$root/.env.example" "$file"
chmod 600 "$file"

get() { sed -n "s/^$1=//p" "$file" | tail -n 1; }

# Rewrite the line in place, or append it.
set_value() {
    awk -v name="$1" -v value="$2" '
        index($0, name "=") == 1 { if (!done) print name "=" value; done = 1; next }
        { print }
        END { if (!done) print name "=" value }
    ' "$file" > "$file.tmp"
    mv "$file.tmp" "$file"
}

if [ "$(get POSTGRES_PASSWORD)" = change-me ]; then
    echo "POSTGRES_PASSWORD is still 'change-me', and an existing database was created with it." >&2
    echo "Change it as described under 'Rotating secrets' in docs/deployment.md, then run this again." >&2
    exit 1
fi

for name in POSTGRES_PASSWORD REDIS_PASSWORD TURN_SECRET S3_ACCESS_KEY S3_SECRET_KEY; do
    case $(get "$name") in
        '' | change-me)
            set_value "$name" "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
            echo "generated $name"
            ;;
    esac
done
echo "$file is ready"
