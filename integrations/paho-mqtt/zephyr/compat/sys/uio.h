/* Copyright 2026 Real Time Logic LLC. Socket-only writev for Paho Socket.c. */
#pragma once
#include <sys/socket.h>

static inline ssize_t writev(int fd, const struct iovec* buffers, int count)
{
   struct msghdr message = { .msg_iov = (struct iovec*)buffers, .msg_iovlen = count };
   return sendmsg(fd, &message, 0);
}
