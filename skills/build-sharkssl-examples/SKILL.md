---
name: build-sharkssl-examples
description: Choose, build and run the examples shipped with SharkSSL Amalgamated on Linux or Windows. Use for native TLS, MQTT, SMQ, web servers, WebSockets, SMTP, certificates or cryptography.
---

# Build a SharkSSL example

Work from the **SharkSSL Amalgamated repository root**. Start with the requested example. If the developer is exploring, run `RayCrypto-ECDSA` first. It signs and verifies locally with demonstration keys and needs only a C toolchain.

On **Linux**, install GCC, GNU Make and binutils. Build and run the example from the repository root.

~~~sh
# Build just this executable and its library.
make -C build -j4 RayCrypto-ECDSA
./build/RayCrypto-ECDSA
~~~

On **Windows**, install Visual Studio with Desktop development with C++ and the Windows SDK. Open a Developer Command Prompt at the repository root.

~~~bat
rem Build one project and its dependencies without loading the whole solution.
msbuild build\VS\RayCrypto-ECDSA.vcxproj /m /p:Configuration=Release /p:Platform=x64
build\VS\bin\x64\Release\RayCrypto-ECDSA.exe
~~~

Look for successful signature verification for the enabled curves. The program also prints a completion banner. Check the verification messages themselves.

## Choose the next task

- Use the [example catalog](references/examples.md) for the exact target, peer or input, expected result, and device-specific work. Replace `RayCrypto-ECDSA` above with the selected Make target or Visual Studio project. Most targets have the same name on both hosts. In particular, SMTP uses `smtp` on Linux and `SMTP-example` on Windows.
- To get all standard examples, clone [RTL JSON](https://github.com/RealTimeLogic/JSON) into `../JSON` alongside SharkSSL for `LED-JSON`. Run `make -C build -j4` on Linux or build [SharkSSL.sln](../../build/VS/SharkSSL.sln) with the same MSBuild options on Windows. Without JSON, Make skips that example. On Windows build the desired projects individually or unload LED-JSON before building the solution. To use a different JSON checkout, set `JSON_ROOT` for Make or `/p:JsonRoot=...` for MSBuild.
- For firmware, combine the selected catalog entry with [the RTOS port skill](../port-sharkssl-examples/SKILL.md). For OpenSSL-style applications, Eclipse Paho, or a third-party package, use [the adapter skill](../use-sharkssl-openssl/SKILL.md).
- For a minimal custom build, the TLS core is [src/SharkSSL.c](../../src/SharkSSL.c). Reuse the example's protocol and board layers as needed. All translation units that use SharkSSL must see the same target and feature configuration. The [Makefile](../../build/Makefile) and [Windows project settings](../../build/VS/SharkSSL.props) show the shipped defaults.

For network examples, build first. Before running, identify the peer, trust material and effect of the operation (publishing, enrollment, sending mail, or opening a listener). A successful build can be verified independently of those runtime inputs.
