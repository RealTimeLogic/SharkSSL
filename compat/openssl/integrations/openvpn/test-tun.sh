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
#   $Id: test-tun.sh 7111 2026-12-06 22:04:33Z wini $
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

# Usage: bash test-tun.sh SHARK_CLIENT STOCK_SERVER RESULTS_DIRECTORY
set -euo pipefail
if [[ $# != 3 || ! -x "$1" || ! -x "$2" ]]; then
    echo "Usage: bash test-tun.sh SHARK_CLIENT STOCK_SERVER RESULTS_DIRECTORY" >&2
    exit 2
fi
client=$(realpath "$1")
server=$(realpath "$2")
umask 077
mkdir -p "$3"
work=$(mktemp -d "$(realpath "$3")/openvpn.XXXXXX")
cd "$work"
echo "Test logs and payloads: $work"
"$client" --version > client-version.txt
"$server" --version > server-version.txt
grep -q '^OpenVPN 2\.6\.13 ' client-version.txt
grep -q 'library versions: SharkSSL' client-version.txt
grep -q '^OpenVPN 2\.6\.13 ' server-version.txt
grep -q 'library versions: OpenSSL' server-version.txt

for ca in ca foreign-server-ca foreign-client-ca; do
    # Match the issuer name in the TLS CertificateRequest for the bad client.
    # Its CA has a different key. The server must reject a presented certificate.
    name=$ca
    if [[ $ca == foreign-client-ca ]]; then name=ca; fi
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -days 7 -subj "/CN=$name" -keyout "$ca.key" -out "$ca.pem" >/dev/null 2>&1
done
for id in server client foreign-server foreign-client; do
    ca=ca
    if [[ $id == foreign-* ]]; then ca=$id-ca; fi
    role=clientAuth
    if [[ $id == *server ]]; then role=serverAuth; fi
    openssl ecparam -name prime256v1 -genkey -noout -out "$id.key"
    openssl req -new -key "$id.key" -subj "/CN=${id#foreign-}" -out "$id.req"
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
        "extendedKeyUsage=$role" >"$id.ext"
    openssl x509 -req -in "$id.req" -CA "$ca.pem" -CAkey "$ca.key" -CAcreateserial \
        -days 5 -extfile "$id.ext" -out "$id.pem" 2>/dev/null
done

run_case()
{
    client=$1
    server=$2
    scenario=$3
    run=$4
    mkdir "$run"
    ip link set lo up
    unshare -n sleep 180 &
    ns=$!
    client_pid= server_pid= listener=
    trap 'for pid in $listener $client_pid $server_pid $ns; do kill "$pid" 2>/dev/null || true; done; wait || true' EXIT
    for i in {1..100}; do
        [[ $(readlink /proc/self/ns/net) != $(readlink "/proc/$ns/ns/net") ]] && break
        sleep .03
    done
    peer=(nsenter -t "$ns" -n)
    ip link add outer-s type veth peer name outer-c
    ip link set outer-c netns "$ns"
    ip addr add 192.0.2.1/30 dev outer-s
    ip link set outer-s up
    "${peer[@]}" ip link set lo up
    "${peer[@]}" ip addr add 192.0.2.2/30 dev outer-c
    "${peer[@]}" ip link set outer-c up

    server_cert=server
    client_cert=client
    if [[ $scenario == bad-server ]]; then server_cert=foreign-server; fi
    if [[ $scenario == bad-client ]]; then client_cert=foreign-client; fi
    common=(--dev tun0 --proto udp4 --ca ca.pem --data-ciphers AES-128-GCM --auth SHA256
            --verb 4 --tls-version-min "$VPN_TLS" --tls-version-max "$VPN_TLS"
            --tls-cipher TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256
            --tls-ciphersuites TLS_AES_128_GCM_SHA256)
    "$server" "${common[@]}" --local 192.0.2.1 --port 21194 --server 10.77.0.0 255.255.255.0 \
        --topology subnet --dh none --cert "$server_cert.pem" --key "$server_cert.key" \
        --remote-cert-tls client >"$run/server.log" 2>&1 &
    server_pid=$!
    for i in {1..200}; do
        grep -q 'Initialization Sequence Completed' "$run/server.log" && break
        kill -0 "$server_pid"
        sleep .05
    done
    grep -q 'Initialization Sequence Completed' "$run/server.log"
    "${peer[@]}" "$client" "${common[@]}" --client --remote 192.0.2.1 21194 --nobind \
        --cert "$client_cert.pem" --key "$client_cert.key" --remote-cert-tls server \
        --verify-x509-name server name >"$run/client.log" 2>&1 &
    client_pid=$!
    for i in {1..160}; do
        grep -q 'Protocol options: .*tls-ekm' "$run/client.log" && break
        grep -q 'VERIFY ERROR' "$run/"*.log && break
        kill -0 "$client_pid" 2>/dev/null || break
        sleep .1
    done
    if [[ $scenario != good ]]; then
        verifier=client
        rejected=server
        if [[ $scenario == bad-client ]]; then
            verifier=server
            rejected=client
        fi
        grep -Ei "VERIFY ERROR: depth=0, error=.*(issuer|signature failure|authority and subject key identifier mismatch).*(CN=|CN = )$rejected" "$run/$verifier.log"
        if grep -q 'Initialization Sequence Completed' "$run/client.log" ||
           "${peer[@]}" ip link show tun0 >/dev/null 2>&1; then
            echo "Unexpected client tunnel in $scenario" >&2
            exit 1
        fi
        return 0
    fi

    grep -F 'Initialization Sequence Completed' "$run/client.log"
    grep -F "Control Channel: TLSv$VPN_TLS" "$run/client.log"
    grep -F "Data Channel: cipher 'AES-128-GCM'" "$run/client.log"
    grep -E 'Protocol options: .*tls-ekm' "$run/client.log"
    grep -E 'VERIFY OK: depth=0, .*CN=client' "$run/server.log"
    grep -E 'VERIFY OK: depth=0, .*CN=server' "$run/client.log"
    client_ip=$("${peer[@]}" ip -4 -o addr show tun0 | awk '{sub(/\/.*/, "", $4); print $4}')
    for direction in up down; do
        receiver=()
        sender=("${peer[@]}")
        dst=10.77.0.1
        if [[ $direction == down ]]; then
            receiver=("${peer[@]}")
            sender=()
            dst=$client_ip
        fi
        "${sender[@]}" ip route get "$dst" | grep -w tun0
        dd if=/dev/urandom of="$run/$direction.sent" bs=1024 count=1 status=none
        "${receiver[@]}" perl -MIO::Socket::INET -e '
            alarm 8;
            my ($addr, $ready) = @ARGV;
            my $sock = IO::Socket::INET->new(LocalAddr=>$addr, LocalPort=>25001, Proto=>"udp") or die $!;
            open(my $file, ">", $ready) or die $!;
            close $file or die $!;
            defined $sock->recv(my $payload, 2048) or die $!;
            print $payload;
        ' "$dst" "$run/$direction.ready" >"$run/$direction.got" &
        listener=$!
        for i in {1..100}; do
            [[ -f "$run/$direction.ready" ]] && break
            kill -0 "$listener"
            sleep .05
        done
        [[ -f "$run/$direction.ready" ]]
        "${sender[@]}" perl -MIO::Socket::INET -e '
            my $sock = IO::Socket::INET->new(PeerAddr=>$ARGV[0], PeerPort=>25001, Proto=>"udp") or die $!;
            local $/;
            my $payload = <STDIN>;
            $sock->send($payload) == length($payload) or die $!;
        ' "$dst" <"$run/$direction.sent"
        wait "$listener"
        listener=
        cmp "$run/$direction.sent" "$run/$direction.got"
        sha256sum "$run/$direction."{sent,got}
    done
}
export -f run_case
for VPN_TLS in 1.2 1.3; do
    export VPN_TLS
    for scenario in good bad-server bad-client; do
        unshare -Urnm bash -euo pipefail -c 'run_case "$@"' _ \
            "$client" "$server" "$scenario" "$work/tls-$VPN_TLS-$scenario"
    done
done
