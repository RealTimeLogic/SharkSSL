# Build the OpenSSH clients

<!-- $Id: README.md 7224 2026-12-19 17:40:47Z wini $ -->

Build `ssh` and `sftp` with RSA authentication. The example uses OpenSSH Portable 9.9p2.

Use Secure Shell (SSH) for remote login and SSH File Transfer Protocol
(SFTP) to transfer files. Both use the adapter's cryptographic operations
within SSH, without TLS. The host key identifies the server. The login key
authenticates the client. See \ref shark_basics_crypto for signatures and
key exchange.

Install GCC, GNU Make and binutils. Pass your OpenSSH Portable `.tar.gz`
archive directly to the script and choose a build path without spaces.

```sh
bash compat/openssl/integrations/openssh/build.sh \
    "$HOME/src/openssh-9.9p2.tar.gz" "$HOME/build/openssh-shark"
```

The build places `ssh` and `sftp` in `$HOME/build/openssh-shark/`.

This build disables PKCS#11, security keys, PAM and zlib compression. For an Arm device, follow the worked OpenSSH example in the Linux guide. The script passes `HOST_TRIPLET` to configure and builds its own target adapter. On 64-bit Arm Linux, both clients use 64 KiB segment alignment. You can also set `SHARKSSL_OSSL_PREFIX` to an existing compatible target prefix. [Linux cross-compilation guide](../README.md)

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped `ssh` | 6,565,264 bytes | 854,784 bytes |
| Stripped `sftp` | 199,000 bytes | 199,000 bytes |
| `ssh` RAM after an authenticated echo | 6,928 KiB | 3,216 KiB |
| `sftp` RAM after upload and download | 2,080 KiB | 2,080 KiB |
| SSH helper RAM during that SFTP session | 7,096 KiB | 3,232 KiB |

Both OpenSSH clients verified the server's host key and authenticated with the same RSA key using SHA-256. The first RAM reading is for an interactive SSH connection. The SFTP readings were taken after a 4 KiB file was uploaded and downloaded byte for byte. `sftp` starts a separate `ssh` process for encryption and authentication. Each process's resident figure includes any pages it shares with the other.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
