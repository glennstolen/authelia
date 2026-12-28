#!/bin/sh
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: Apache-2.0

# Starts an image built from Dockerfile.patched and checks that it answers:
#
#   .github/patched_image_test.sh <image> <version>
#
# Not as root, with a read-only filesystem and no capabilities, so that the image
# works in a strict setup too.
set -eu

image=$1
version=$2

got=$(docker run --rm "${image}" authelia --version)
if [ "${got}" != "authelia version ${version}" ]; then
	echo "The image says \"${got}\", not \"authelia version ${version}\"." >&2
	exit 1
fi

dir=$(mktemp -d)
id=
trap '[ -z "${id}" ] || docker rm -f "${id}" >/dev/null; rm -rf "${dir}"' EXIT

cat >"${dir}/configuration.yml" <<'EOF'
identity_validation:
  reset_password:
    jwt_secret: 'only-for-this-test-0123456789abcdef'
authentication_backend:
  file:
    path: '/config/users.yml'
access_control:
  default_policy: 'one_factor'
session:
  secret: 'only-for-this-test-0123456789abcdef'
  cookies:
    - domain: 'example.com'
      authelia_url: 'https://auth.example.com'
storage:
  encryption_key: 'only-for-this-test-0123456789abcdef'
  local:
    path: '/tmp/db.sqlite3'
notifier:
  filesystem:
    filename: '/tmp/notification.txt'
EOF
hash=$(docker run --rm "${image}" authelia crypto hash generate argon2 --random --no-confirm | sed -n 's/^Digest: //p')
printf "users:\n  tu_login:\n    displayname: 'tu_login'\n    password: '%s'\n    email: 'tu_login@example.com'\n" "${hash}" >"${dir}/users.yml"
chmod 755 "${dir}"
chmod 644 "${dir}"/*.yml

id=$(docker run -d --read-only --cap-drop ALL --security-opt no-new-privileges:true \
	--tmpfs /tmp:mode=1777 -v "${dir}:/config:ro" "${image}")

for _ in $(seq 30); do
	if docker exec "${id}" wget -q -O - http://127.0.0.1:9091/api/health 2>/dev/null | grep -q '"OK"'; then
		page=$(docker exec "${id}" wget -q -O - http://127.0.0.1:9091/)
		script=$(printf '%s' "${page}" | sed -n 's/.*src="\.\{0,1\}\/\{0,1\}\(static\/js\/[^"]*\.js\)".*/\1/p' | head -n 1)
		if [ -z "${script}" ]; then
			echo "The login page names no script, so the frontend is not in the image." >&2
			exit 1
		fi
		docker exec "${id}" wget -q -O /dev/null "http://127.0.0.1:9091/${script}"
		echo "${got}: starts, and serves the login page."
		exit 0
	fi
	sleep 1
done

echo "Authelia did not answer in 30 seconds. Its log:" >&2
docker logs "${id}" >&2
exit 1
