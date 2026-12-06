# Build the RAUC offline bundle reader {#SharkSslOpenSslIntegrationRAUC}

<!-- $Id: README.md 7111 2026-12-06 22:04:33Z wini $ -->

Extract RAUC 1.13. Install a C compiler, binutils, pkg-config, Meson, Ninja,
GLib and GIO development files (including gio-unix and `gdbus-codegen`), and the SquashFS tools.

```sh
bash compat/openssl/integrations/rauc/build.sh \
    "$HOME/src/rauc-1.13" "$HOME/build/rauc-shark"
```

The resulting bundle reader is `$HOME/build/rauc-shark/rauc`.
