#!/usr/bin/env bash
# Installs the osquery release the integration tests run against. The version
# and checksums live only here: CI and `task orb:osquery-install` both call
# this script. Needs root and a Debian-based host.
set -euo pipefail

VERSION="5.24.1"

arch="$(dpkg --print-architecture)"
case "$arch" in
  amd64) sha256="c6a37aec1156712cce0fafeb01a3697a2b73a1863a2b39fc3473b07600aea68d" ;;
  arm64) sha256="6a14f55b8be802e1e9b10108295ce7df82437e02161f28030ce71711fbf27a64" ;;
  *)
    echo "install-osquery: unsupported architecture $arch" >&2
    exit 1
    ;;
esac

deb="$(mktemp -d)/osquery.deb"
trap 'rm -rf "$(dirname "$deb")"' EXIT

curl -fsSL --retry 3 -o "$deb" \
  "https://github.com/osquery/osquery/releases/download/${VERSION}/osquery_${VERSION}-1.linux_${arch}.deb"
echo "${sha256}  ${deb}" | sha256sum --check --quiet
dpkg -i "$deb"
