#!/bin/sh
# Managed compatibility wrapper; legacy implementation is archived.
set -eu
exec systemctl start wg-quick@wg0.service
