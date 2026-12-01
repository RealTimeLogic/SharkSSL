POSIX poll dispatcher
=====================

Use this dispatcher to support more simultaneous connections on QNX and
other compatible POSIX targets. Poll removes the generic select dispatcher's
FD_SETSIZE limit from socket dispatch, timed reads, and connection waits.
On Linux, epoll remains the recommended dispatcher, especially for large
connection sets.

Build selection
---------------

Mako selects poll automatically with plat=qnx. Standalone QNX library
builds and the supplied POSIX makefiles select it with BA_USE_POLL=1.
The option accepts 0 or 1 and defaults to 0 outside Mako's QNX build.
Do not enable BA_USE_EPOLL at the same time.

For custom builds, define BA_USE_POLL=1 and put inc/arch/NET/poll before
any other socket HttpCfg.h directory for both BAS and the application.
Keep inc/arch/Posix and inc in the include path. For example:

   # Use the poll socket header throughout the build.
   -Iinc/arch/NET/poll -Iinc/arch/Posix -Iinc -DBA_USE_POLL=1

The full-SDK BAS/BWS amalgamations then select this directory's SoDisp.c.
Builds that compile port sources separately must select it explicitly.
Use exactly one dispatcher. Clean and rebuild the library and application,
including prebuilt libraries, when switching dispatchers.

The target must provide POSIX poll(), sockets, and a monotonic clock.
This is not a Windows socket port.

Connection capacity
-------------------

Allow enough operating-system sockets, file descriptors, and memory for
the desired connections. Configure the HTTP connection pool as well,
using conncnt in Mako. Increasing FD_SETSIZE is unnecessary for poll's
socket paths.

See "HTTP Engine and Sockets" in the C reference:
doc/en/C/reference/html/MaxSockets.html#maxsockets_dispatcher
For Mako build instructions, see examples/MakoServer/make/README.txt.
