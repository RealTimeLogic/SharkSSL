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
#   $Id: test-sftp.sh 7105 2026-12-06 07:48:19Z gianluca $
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
if [[ $# != 4 ]]; then
    echo "Usage: bash test-sftp.sh SSH SFTP STOCK_SSHD RESULTS_DIR" >&2
    exit 2
fi
ssh=$(realpath "$1")
sftp=$(realpath "$2")
sshd=$(realpath "$3")
mkdir -p "$4"
umask 077
work=$(mktemp -d "$(realpath "$4")/openssh.XXXXXX")
cd "$work"
echo "Results: $work"
mkdir keys
server_pid=
cleanup() {
    if [[ -n $server_pid ]]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
    rm -f -- keys/host keys/openssh keys/protected keys/pem keys/foreign askpass
}
trap cleanup EXIT
ssh-keygen -q -t ed25519 -N '' -f keys/host
ssh-keygen -q -t rsa -b 2048 -N '' -f keys/openssh
ssh-keygen -q -t rsa -b 3072 -m PEM -N '' -f keys/pem
ssh-keygen -q -t rsa -b 2048 -N '' -f keys/foreign
ssh-keygen -q -t rsa -b 3072 -N 'fixture passphrase' -f keys/protected
head -1 keys/openssh | grep -Fxq -- '-----BEGIN OPENSSH PRIVATE KEY-----'
head -1 keys/protected | grep -Fxq -- '-----BEGIN OPENSSH PRIVATE KEY-----'
head -1 keys/pem | grep -Fxq -- '-----BEGIN RSA PRIVATE KEY-----'
cat keys/openssh.pub keys/protected.pub keys/pem.pub > authorized_keys
cat > askpass <<'ASKPASS'
#!/bin/sh
printf '%s\n' "${TEST_KEY_PASSPHRASE:-fixture passphrase}"
ASKPASS
chmod 700 askpass
port=$(perl -MIO::Socket::INET -e 'my $s=IO::Socket::INET->new(LocalAddr=>"127.0.0.1",LocalPort=>0,Listen=>1) or die $!; print $s->sockport')
user=$(id -un)
cat > server.conf <<CONF
ListenAddress 127.0.0.1
Port $port
HostKey "$work/keys/host"
PidFile "$work/sshd.pid"
AuthorizedKeysFile "$work/authorized_keys"
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
PubkeyAcceptedAlgorithms rsa-sha2-256
AllowUsers $user
StrictModes yes
DisableForwarding yes
Subsystem sftp internal-sftp
LogLevel DEBUG2
CONF
"$sshd" -t -f "$work/server.conf"
"$sshd" -D -e -f "$work/server.conf" > server.log 2>&1 &
server_pid=$!
for ((i=0;i<100;i++)); do
    if grep -Fq 'Server listening on' server.log; then break; fi
    kill -0 "$server_pid" 2>/dev/null || { cat server.log >&2; exit 1; }
    sleep 0.05
done
grep -Fq 'Server listening on' server.log
printf '[127.0.0.1]:%s %s\n' "$port" "$(cat keys/host.pub)" > known_hosts
cat > client.conf <<CONF
Host fixture
    HostName 127.0.0.1
    Port $port
    User $user
    StrictHostKeyChecking yes
    UserKnownHostsFile "$work/known_hosts"
    GlobalKnownHostsFile /dev/null
    IdentityAgent none
    IdentitiesOnly yes
    BatchMode yes
    PreferredAuthentications publickey
    KexAlgorithms curve25519-sha256
    HostKeyAlgorithms ssh-ed25519
    PubkeyAcceptedAlgorithms rsa-sha2-256
    Ciphers aes128-ctr
    MACs hmac-sha2-256
    ConnectTimeout 5
CONF
unset SSH_AUTH_SOCK
dd if=/dev/urandom of=upload.bin bs=100003 count=2 status=none
dd if=/dev/urandom of=download.bin bs=79999 count=3 status=none
for format in openssh protected pem; do
    options=()
    if [[ $format == protected ]]; then
        options=(-oBatchMode=no)
        export SSH_ASKPASS="$work/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=:0
    else
        unset SSH_ASKPASS SSH_ASKPASS_REQUIRE
    fi
    "$ssh" -vvv "${options[@]}" -F client.conf -i "$work/keys/$format" fixture 'printf SSH-OK' > "$format.result" 2> "$format.ssh.log"
    test "$(cat "$format.result")" = SSH-OK
    grep -Fq 'signing using rsa-sha2-256' "$format.ssh.log"
    printf 'put upload.bin "%s/%s.uploaded"\nget "%s/download.bin" %s.downloaded\n' \
        "$work" "$format" "$work" "$format" > batch
    "$sftp" -vvv "${options[@]}" -S "$ssh" -F client.conf -i "$work/keys/$format" -b batch fixture > "$format.sftp.log" 2>&1
    cmp upload.bin "$format.uploaded"
    cmp download.bin "$format.downloaded"
    grep -Fq 'signing using rsa-sha2-256' "$format.sftp.log"
    printf 'PASS %s RSA authentication, SFTP upload and download\n' "$format"
done
rc=0
"$ssh" -F client.conf -i "$work/keys/foreign" fixture true > foreign.log 2>&1 || rc=$?
[[ $rc == 255 ]]
grep -Fq 'Permission denied (publickey)' foreign.log
echo 'PASS unauthorized RSA identity rejected'
rc=0
TEST_KEY_PASSPHRASE=incorrect SSH_ASKPASS="$work/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
    "$ssh" -vv -oBatchMode=no -oNumberOfPasswordPrompts=1 -F client.conf -i "$work/keys/protected" \
    fixture true > wrong-passphrase.log 2>&1 || rc=$?
[[ $rc == 255 ]]
grep -Fq 'Server accepts key:' wrong-passphrase.log
grep -Fq 'Permission denied (publickey)' wrong-passphrase.log
echo 'PASS protected identity rejected with wrong passphrase'
