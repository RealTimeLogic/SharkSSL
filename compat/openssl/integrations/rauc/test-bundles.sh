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
#   $Id: test-bundles.sh 7105 2026-12-06 07:48:19Z gianluca $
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
if [[ $# != 3 ]]; then
    echo "Usage: bash test-bundles.sh SHARKSSL_BUILD_DIR STOCK_READER STOCK_WRITER" >&2
    exit 2
fi
build=$(realpath "$1")
stock=$(realpath "$2")
writer=$(realpath "$3")
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir content
cat > content/manifest.raucm <<'MANIFEST'
[update]
compatible=sharkssl-test
version=1

[bundle]
format=plain

[image.rootfs]
filename=rootfs.img
MANIFEST
printf 'SharkSSL RAUC verification\n' > content/rootfs.img
cat > build.conf <<'CONFIG'
[system]
compatible=sharkssl-test
bootloader=noop
bundle-formats=plain

[slot.rootfs.0]
device=/dev/null
type=raw
CONFIG
ca_ext=$'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign'
for ca in A B Impostor; do
    subject=$ca
    if [[ $ca == Impostor ]]; then subject=A; fi
    openssl req -new -x509 -newkey rsa:2048 -nodes -days 3 -sha256 -subj "/CN=root $subject" \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "$ca.key" -out "$ca.pem" 2> issuance.log
    for policy in default codesign; do
        cp build.conf "$ca-$policy.conf"
        printf '\n[keyring]\npath=%s/%s.pem\n' "$work" "$ca" >> "$ca-$policy.conf"
        if [[ $policy == codesign ]]; then echo 'check-purpose=codesign' >> "$ca-$policy.conf"; fi
    done
done
issue() {
    local name=$1 issuer=$2 extensions=$3
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$name.key" -out cert.csr 2> issuance.log
    printf '%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$extensions" > cert.ext
    openssl x509 -req -in cert.csr -CA "$issuer.pem" -CAkey "$issuer.key" -CAcreateserial \
        -days 2 -sha256 -extfile cert.ext -out "$name.pem" 2>> issuance.log
}
issue caA A "$ca_ext"
issue caB B "$ca_ext"
issue caTLS A "$ca_ext"$'\nextendedKeyUsage=serverAuth'
leaf='basicConstraints=critical,CA:FALSE'
for item in 'signer caA digitalSignature codeSigning,emailProtection' 'foreign caB digitalSignature codeSigning,emailProtection' \
            'pure caA digitalSignature codeSigning' 'tls caA digitalSignature serverAuth' \
            'wrongKU caA keyEncipherment codeSigning' 'noKU caA - codeSigning' 'wrongCA caTLS digitalSignature codeSigning' \
            'noEKU caA digitalSignature -'; do
    read -r name issuer ku eku <<< "$item"
    ext=$leaf
    if [[ $ku != - ]]; then ext+=$'\nkeyUsage=critical,'"$ku"; fi
    if [[ $eku != - ]]; then ext+=$'\nextendedKeyUsage='"$eku"; fi
    issue "$name" "$issuer" "$ext"
done
bundle() {
    local name=$1 signer=$2
    shift 2
    local chain=()
    for cert in "$@"; do chain+=("--intermediate=$cert.pem"); done
    "$writer" -c build.conf bundle --mksquashfs-args='-processors 1' --cert="$signer.pem" --key="$signer.key" \
        "${chain[@]}" content "$name.raucb" >writer.log 2>&1 || { cat writer.log >&2; return 1; }
}
bundle valid signer caA
bundle foreign foreign caB
bundle missing signer
bundle embeddedRoot foreign B caB
bundle extra signer caB caA
for cert in pure tls wrongKU noKU noEKU; do bundle "$cert" "$cert" caA; done
bundle wrongCA wrongCA caTLS
flip_byte() {
    local file=$1 offset=$2 byte
    byte=$(od -An -tu1 -j "$offset" -N1 "$file")
    printf '%b' "$(printf '\\%03o' "$((byte ^ 1))")" | dd of="$file" bs=1 seek="$offset" conv=notrunc status=none
}
cp valid.raucb changedPayload.raucb
flip_byte changedPayload.raucb 128
cp valid.raucb changedSignature.raucb
flip_byte changedSignature.raucb "$(( $(stat -c %s valid.raucb) - 9 ))"
total=0
check() {
    local ca=$1 policy=$2 name=$3 leaf_name=${4:-} issuer=${5:-} expected=1
    if [[ -n $leaf_name ]]; then expected=0; fi
    for reader in "$stock" "$build/rauc"; do
        rc=0
        "$reader" -c "$ca-$policy.conf" info "$name.raucb" > reader.out 2>&1 || rc=$?
        if [[ $rc != "$expected" ]]; then cat reader.out >&2; return 1; fi
        if [[ $rc == 0 ]]; then
            sed -n '/^Certificate Chain:/,$p' reader.out > chain.out
            if [[ $reader == "$stock" ]]; then cp chain.out stock.chain; else diff -u stock.chain chain.out; fi
        fi
    done
    rc=0
    "$build/verify-bundle" "$name.raucb" "$ca.pem" "$policy" > path.out || rc=$?
    [[ $rc == "$expected" ]]
    if [[ $rc == 0 ]]; then
        for cert in "$leaf_name" "$issuer" "$ca"; do
            openssl x509 -in "$cert.pem" -outform DER | sha256sum | cut -d' ' -f1
        done > expected.path
        diff -u expected.path path.out
    fi
    total=$((total+1))
    printf 'PASS %s %s %s\n' "$ca" "$policy" "$name"
}
for policy in codesign default; do
    check A "$policy" valid signer caA
    for name in changedPayload changedSignature foreign missing embeddedRoot; do check A "$policy" "$name"; done
    check B "$policy" foreign foreign caB
    check B "$policy" embeddedRoot foreign caB
    check A "$policy" extra signer caA
    check Impostor "$policy" valid
done
check A codesign pure pure caA
check A codesign tls
check A codesign wrongKU
check A codesign noKU noKU caA
check A codesign wrongCA
check A codesign noEKU
check A default pure
check A default noEKU noEKU caA
printf '%d comparisons passed\n' "$total"
