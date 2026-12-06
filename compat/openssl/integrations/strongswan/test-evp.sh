#!/usr/bin/env bash
#     ____             _________                __                _
#    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
#   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
#  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
# /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
#                                                       /____/
#
#                 SharkSSL Embedded SSL/TLS Stack
# ***************************************************************************
#   PROGRAM MODULE
#
#   $Id: test-evp.sh 7108 2026-12-06 13:55:16Z gianluca $
#
#   COPYRIGHT:  Real Time Logic LLC, 2010 - 2026
#
#   This software is copyrighted by and is the sole property of Real
#   Time Logic LLC.  All rights, title, ownership, or other interests in
#   the software remain the property of Real Time Logic LLC.  This
#   software may only be used in accordance with the terms and
#   conditions stipulated in the corresponding license agreement under
#   which the software has been supplied.  Any unauthorized use,
#   duplication, transmission, distribution, or disclosure of this
#   software is expressly forbidden.
#
#   This Copyright notice may not be removed or modified without prior
#   written consent of Real Time Logic LLC.
#
#   Real Time Logic LLC. reserves the right to modify this software
#   without notice.
#
#               http://www.realtimelogic.com
#               http://www.sharkssl.com
# ***************************************************************************

set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: bash test-evp.sh SHARKSSL_TEST_BINARY OPENSSL_TEST_BINARY" >&2
    exit 2
fi
alice=77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
bob=5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb
apub=8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
bpub=de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
shared=4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
"$1" --check-errors
for binary in "$@"; do
    [[ $("$binary" "$alice" "$bpub") == "$apub"$'\n'"$shared" ]]
    [[ $("$binary" "$bob" "$apub") == "$bpub"$'\n'"$shared" ]]
    if "$binary" "$alice" "$(printf '%064d' 0)" >/dev/null; then exit 1; fi
done
# Keep the freshly generated private key in each process.
coproc SHARK { exec "$1"; }
sharkpid=$SHARK_PID
exec {fromshark}<&"${SHARK[0]}" {toshark}>&"${SHARK[1]}"
read -r spub <&"$fromshark"
reference=$(printf '%s\n' "$spub" | "$2")
read -r opub <<< "$reference"
printf '%s\n' "$opub" >&"$toshark"
read -r ssecret <&"$fromshark"
wait "$sharkpid"
[[ ${#ssecret} == 64 && $ssecret == "${reference#*$'\n'}" ]]
echo 'PASS RFC 7748 in both directions, rejected all-zero peer, fresh SharkSSL/OpenSSL shared secret'
