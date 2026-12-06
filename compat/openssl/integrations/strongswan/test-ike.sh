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
#   $Id: test-ike.sh 7108 2026-12-06 13:55:16Z gianluca $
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
if [[ $# != 2 || $EUID != 0 ]]; then
    echo "Usage (root): bash test-ike.sh STRONGSWAN_PREFIX RESULTS_DIR" >&2
    exit 2
fi
prefix=$(realpath "$1")
mkdir -p "$2"
umask 077
work=$(mktemp -d "$(realpath "$2")/ike.XXXXXX")
echo "Results: $work"
cd "$work"
mkdir pki
processes=()
stop_peers() {
    local pid
    for pid in "${processes[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${processes[@]}"; do wait "$pid" 2>/dev/null || true; done
    processes=()
}
cleanup() {
    stop_peers
    rm -f pki/*.key
}
trap cleanup EXIT
for ca in issuer foreign; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -sha256 -subj "/CN=$ca" \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "pki/$ca.key" -out "pki/$ca.pem" 2>/dev/null
done
for side in left right; do
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$side.test" \
        -keyout "pki/$side.key" -out "pki/$side.csr" 2>/dev/null
    printf 'subjectAltName=DNS:%s.test\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n' "$side" > pki/ext
    openssl x509 -req -in "pki/$side.csr" -CA pki/issuer.pem -CAkey pki/issuer.key -CAcreateserial \
        -days 2 -sha256 -extfile pki/ext -out "pki/$side.pem" 2>/dev/null
done
ns() { nsenter -t "$1" -n -m -- "${@:2}"; }
ctl() {
    local side=$1
    shift
    ns "${anchor[$side]}" env STRONGSWAN_CONF="$work/$mode/$side/daemon.conf" \
        SWANCTL_DIR="$work/$mode/$side" "$prefix/sbin/swanctl" "$@"
}
for mode in foreign trusted; do
    declare -A anchor daemon
    for side in left right; do
        if [[ $side == left ]]; then localip=10.78.0.1; remoteip=10.78.0.2; other=right; provider=sharkssl
        else localip=10.78.0.2; remoteip=10.78.0.1; other=left; provider=openssl; fi
        dir="$work/$mode/$side"
        mkdir -p "$dir"/{x509,x509ca,rsa}
        ln -s "$work/pki/$side.key" "$dir/rsa/identity.pem"
        cp "pki/$side.pem" "$dir/x509/identity.pem"
        issuer=issuer
        if [[ $side == left && $mode == foreign ]]; then issuer=foreign; fi
        cp "pki/$issuer.pem" "$dir/x509ca/trust.pem"
        cat > "$dir/daemon.conf" <<CONF
charon {
    load = random nonce aes sha2 sha1 hmac kdf mgf1 gmp pubkey pkcs1 pkcs8 pem x509 constraints $provider kernel-netlink socket-default vici
    threads = 6
}
swanctl {
    load = random pem pkcs1 pkcs8 x509
}
CONF
        cat > "$dir/swanctl.conf" <<CONF
connections {
    peer {
        version = 2
        local_addrs = $localip
        remote_addrs = $remoteip
        proposals = aes128-sha256-x25519
        send_cert = always
        mobike = no
        local {
            auth = rsa-sha256
            id = $side.test
            certs = identity.pem
        }
        remote {
            auth = rsa-sha256
            id = $other.test
        }
        children {
            traffic {
                mode = transport
                local_ts = $localip/32[tcp]
                remote_ts = $remoteip/32[tcp]
                esp_proposals = aes128-sha256
            }
        }
    }
}
CONF
        unshare --net --mount --propagation private sh -ec 'mount -t tmpfs tmpfs /run; touch "$1"; exec sleep 600' sh "$dir/ready" &
        anchor[$side]=$!
        processes+=("$!")
        for ((i=0;i<100;i++)); do [[ -f $dir/ready ]] && break; sleep .05; done
        test -f "$dir/ready"
    done
    ns "${anchor[left]}" ip link add left type veth peer name right netns "${anchor[right]}"
    for side in left right; do
        addr=10.78.0.1; [[ $side == right ]] && addr=10.78.0.2
        ns "${anchor[$side]}" ip link set lo up
        ns "${anchor[$side]}" ip addr add "$addr/30" dev "$side"
        ns "${anchor[$side]}" ip link set "$side" up
        dir="$work/$mode/$side"
        nsenter -t "${anchor[$side]}" -n -m -- env STRONGSWAN_CONF="$dir/daemon.conf" \
            stdbuf -oL "$prefix/libexec/ipsec/charon" --debug-ike 2 --debug-cfg 2 > "$dir/charon.log" 2>&1 &
        daemon[$side]=$!
        processes+=("$!")
        for ((i=0;i<100;i++)); do
            kill -0 "${daemon[$side]}" || { tail -20 "$dir/charon.log"; exit 1; }
            if ctl "$side" --stats >/dev/null 2>&1; then break; fi
            sleep .05
        done
        ctl "$side" --load-all --file "$dir/swanctl.conf" > "$dir/load.log" 2>&1
    done
    ctl left --list-algs > "$mode/algorithms"
    grep -Ei 'CURVE_25519.*\[sharkssl\]' "$mode/algorithms" >/dev/null
    cp "/proc/${daemon[left]}/maps" "$mode/left/maps"
    grep -Fq 'libstrongswan-sharkssl.so' "$mode/left/maps"
    if grep -Eq '/(libcrypto\.so|libssl\.so|libstrongswan-(openssl|curve25519)\.so)' "$mode/left/maps"; then
        echo 'Unexpected cryptographic provider in the initiator' >&2; exit 1
    fi
    grep -Fq 'libstrongswan-openssl.so' "/proc/${daemon[right]}/maps"
    rc=0
    ctl left --initiate --child traffic --timeout 15 > "$mode/initiate.log" 2>&1 || rc=$?
    if [[ $mode == foreign ]]; then
        test "$rc" -ne 0
        grep -Ei 'no trusted RSA public key|issuer.*not found|no issuer certificate' "$mode/left/charon.log" >/dev/null
        ctl left --list-sas > "$mode/sas"
        if grep -q INSTALLED "$mode/sas"; then exit 1; fi
        test -z "$(ns "${anchor[left]}" ip xfrm state list nokeys)"
        echo 'PASS foreign issuer refused before ESP installation'
    else
        test "$rc" -eq 0
        grep -Fq "authentication of 'right.test' with RSA_EMSA_PKCS1_SHA2_256 successful" "$mode/left/charon.log"
        grep -Fq "authentication of 'left.test' with RSA_EMSA_PKCS1_SHA2_256 successful" "$mode/right/charon.log"
        dd if=/dev/urandom of=request bs=100003 count=2 status=none
        dd if=/dev/urandom of=response bs=79999 count=3 status=none
        nsenter -t "${anchor[right]}" -n -m -- timeout 15 perl -MIO::Socket::INET -e '
            chdir shift or die $!;
            $s=IO::Socket::INET->new(LocalAddr=>"10.78.0.2",LocalPort=>19002,Listen=>1) or die $!;
            open my $r,">","listening" or die $!; close $r;
            $p=$s->accept or die $!; open my $f,">","received" or die $!;
            while (($n=sysread($p,$b,16384))>0){print $f $b or die $!} defined($n) or die $!;
            close $f or die $!; open my $g,"<","response" or die $!;
            while(read($g,$b,16384)){print $p $b or die $!} close $p or die $!;' "$work" &
        listener=$!
        processes+=("$listener")
        for ((i=0;i<100;i++)); do [[ -e listening ]] && break; sleep .05; done
        test -f listening
        ns "${anchor[left]}" timeout 15 nc -N 10.78.0.2 19002 < request > returned
        wait "$listener"
        unset 'processes[-1]'
        cmp request received
        cmp response returned
        ctl left --list-sas > "$mode/sas"
        grep -q 'CURVE_25519' "$mode/sas"
        grep -q 'INSTALLED, TRANSPORT, ESP' "$mode/sas"
        grep -Eq 'in .* [1-9][0-9]* bytes' "$mode/sas"
        grep -Eq 'out .* [1-9][0-9]* bytes' "$mode/sas"
        echo 'PASS mutual RSA/SHA-256 and exact bidirectional TCP over ESP with X25519'
    fi
    stop_peers
done
