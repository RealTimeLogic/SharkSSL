# Build the OpenSSH clients {#SharkSslOpenSslIntegrationOpenSSH}

<!-- $Id: README.md 7111 2026-12-06 22:04:33Z wini $ -->

Install GCC, GNU Make and binutils. Pass the OpenSSH Portable 9.9p2 release
archive directly to the script and choose a build path without spaces.

```sh
bash compat/openssl/integrations/openssh/build.sh \
    "$HOME/src/openssh-9.9p2.tar.gz" "$HOME/build/openssh-shark"
```

The build places `ssh` and `sftp` in `$HOME/build/openssh-shark/`.
