/*
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 SharkSSL Embedded SSL/TLS Stack
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: bio.h 7156 2026-12-12 08:46:15Z gianluca $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2026
 *
 *   This software is copyrighted by and is the sole property of Real
 *   Time Logic LLC.  All rights, title, ownership, or other interests in
 *   the software remain the property of Real Time Logic LLC. This
 *   software may only be used in accordance with the terms and
 *   conditions stipulated in the corresponding license agreement under
 *   which the software has been supplied. Any unauthorized use,
 *   duplication, transmission, distribution, or disclosure of this
 *   software is expressly forbidden.
 *
 *   This Copyright notice may not be removed or modified without prior
 *   written consent of Real Time Logic LLC.
 *
 *   Real Time Logic LLC. reserves the right to modify this software
 *   without notice.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

/*
 *   OpenSSL source compatibility.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_BIO_H
#define SHARKSSL_EXPERIMENT_OPENSSL_BIO_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/err.h>
#include <openssl/buffer.h>
#endif
#if SHARKSSL_OSSL_HAS_BIO
#include <stdint.h>
#include <stddef.h>

/* These opaque objects and prefixed symbols are not OpenSSL ABI objects.
   Do not combine this include directory with OpenSSL headers in one TU. */
#include <openssl/types.h>

#define BIO_TYPE_NONE 0
#define BIO_TYPE_SOURCE_SINK 0x0400
#define BIO_TYPE_MEM (1 | BIO_TYPE_SOURCE_SINK)
#if SHARKSSL_OSSL_ENABLE_FILE_BIO
#include <stdio.h>
#define BIO_TYPE_FILE (2 | BIO_TYPE_SOURCE_SINK)
#define BIO_C_FILE_TELL 133
#define BIO_tell(b) BIO_ctrl((b),BIO_C_FILE_TELL,0,NULL)
#define BIO_new_fp SharkSslOssl_BIO_new_fp
#define BIO_C_GET_FILE_PTR 107
#define BIO_C_SET_FILENAME 108
#define BIO_FP_READ 0x02
#define BIO_FP_TEXT 0x10
#define BIO_s_file SharkSslOssl_BIO_s_file
#define BIO_new_file SharkSslOssl_BIO_new_file
#define BIO_get_fp(b,p) BIO_ctrl((b),BIO_C_GET_FILE_PTR,0,(void*)(p))
#define BIO_read_filename(b,name) ((int)BIO_ctrl((b),BIO_C_SET_FILENAME,BIO_CLOSE | BIO_FP_READ,(void*)(name)))
#endif
#if SHARKSSL_OSSL_HAS_TLS && SHARKSSL_OSSL_ENABLE_SOCKET
#define BIO_TYPE_DESCRIPTOR 0x0100
#define BIO_TYPE_SOCKET (5 | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR)
#define BIO_C_SET_FD 104
#define BIO_C_SET_NBIO 102
#define BIO_set_nbio(b,on) BIO_ctrl((b),BIO_C_SET_NBIO,(on),NULL)
#define BIO_C_GET_FD 105
#define BIO_s_socket SharkSslOssl_BIO_s_socket
#define BIO_new_socket SharkSslOssl_BIO_new_socket
#define BIO_get_fd(b,p) BIO_ctrl((b),BIO_C_GET_FD,0,(p))
#define BIO_set_fd(b,fd,c) BIO_int_ctrl((b),BIO_C_SET_FD,(c),(fd))
#endif
#define BIO_CLOSE 1
#define BIO_NOCLOSE 0
#define BIO_FLAGS_READ 1
#define BIO_FLAGS_WRITE 2
#define BIO_FLAGS_IO_SPECIAL 4
#define BIO_FLAGS_RWS 7
#define BIO_FLAGS_SHOULD_RETRY 8
#define BIO_CTRL_RESET 1
#define BIO_CTRL_EOF 2
#define BIO_CTRL_INFO 3
#define BIO_CTRL_GET_CLOSE 8
#define BIO_CTRL_SET_CLOSE 9
#define BIO_CTRL_PENDING 10
#define BIO_CTRL_FLUSH 11
#define BIO_CTRL_DUP 12
#define BIO_CTRL_WPENDING 13
#define BIO_C_GET_BUF_MEM_PTR 115
#define BIO_C_SET_BUF_MEM_EOF_RETURN 130

#define BIO_new SharkSslOssl_BIO_new
#define BIO_free SharkSslOssl_BIO_free
#define BIO_up_ref SharkSslOssl_BIO_up_ref
#define BIO_read SharkSslOssl_BIO_read
#define BIO_write SharkSslOssl_BIO_write
#define BIO_read_ex SharkSslOssl_BIO_read_ex
#define BIO_write_ex SharkSslOssl_BIO_write_ex
#define BIO_ctrl SharkSslOssl_BIO_ctrl
#define BIO_int_ctrl SharkSslOssl_BIO_int_ctrl
#define BIO_ctrl_pending SharkSslOssl_BIO_ctrl_pending
#define BIO_set_data SharkSslOssl_BIO_set_data
#define BIO_get_data SharkSslOssl_BIO_get_data
#define BIO_set_init SharkSslOssl_BIO_set_init
#define BIO_get_init SharkSslOssl_BIO_get_init
#define BIO_set_shutdown SharkSslOssl_BIO_set_shutdown
#define BIO_get_shutdown SharkSslOssl_BIO_get_shutdown
#define BIO_set_flags SharkSslOssl_BIO_set_flags
#define BIO_clear_flags SharkSslOssl_BIO_clear_flags
#define BIO_test_flags SharkSslOssl_BIO_test_flags
#define BIO_get_new_index SharkSslOssl_BIO_get_new_index
#define BIO_meth_new SharkSslOssl_BIO_meth_new
#define BIO_meth_free SharkSslOssl_BIO_meth_free
#define BIO_meth_set_read SharkSslOssl_BIO_meth_set_read
#define BIO_meth_set_write SharkSslOssl_BIO_meth_set_write
#define BIO_puts SharkSslOssl_BIO_puts
#define BIO_gets SharkSslOssl_BIO_gets
#define BIO_meth_set_puts SharkSslOssl_BIO_meth_set_puts
#define BIO_ctrl_wpending SharkSslOssl_BIO_ctrl_wpending
#define BIO_number_read SharkSslOssl_BIO_number_read
#define BIO_number_written SharkSslOssl_BIO_number_written
#define BIO_method_type SharkSslOssl_BIO_method_type
#define BIO_method_name SharkSslOssl_BIO_method_name
#define BIO_meth_set_read_ex SharkSslOssl_BIO_meth_set_read_ex
#define BIO_meth_set_write_ex SharkSslOssl_BIO_meth_set_write_ex
#define BIO_meth_set_ctrl SharkSslOssl_BIO_meth_set_ctrl
#define BIO_meth_set_create SharkSslOssl_BIO_meth_set_create
#define BIO_meth_set_destroy SharkSslOssl_BIO_meth_set_destroy
#define BIO_s_mem SharkSslOssl_BIO_s_mem
#if SHARKSSL_OSSL_ENABLE_CMS_READER
#define BIO_new_mem_buf SharkSslOssl_BIO_new_mem_buf_sized
#else
#define BIO_new_mem_buf SharkSslOssl_BIO_new_mem_buf
#endif

#define BIO_should_read(b) BIO_test_flags((b),BIO_FLAGS_READ)
#define BIO_should_write(b) BIO_test_flags((b),BIO_FLAGS_WRITE)
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define BIO_should_io_special(b) BIO_test_flags((b),BIO_FLAGS_IO_SPECIAL)
#endif
#define BIO_should_retry(b) BIO_test_flags((b),BIO_FLAGS_SHOULD_RETRY)
#define BIO_set_retry_read(b) BIO_set_flags((b),BIO_FLAGS_READ|BIO_FLAGS_SHOULD_RETRY)
#define BIO_set_retry_write(b) BIO_set_flags((b),BIO_FLAGS_WRITE|BIO_FLAGS_SHOULD_RETRY)
#define BIO_clear_retry_flags(b) BIO_clear_flags((b),BIO_FLAGS_RWS|BIO_FLAGS_SHOULD_RETRY)
#define BIO_eof(b) ((int)BIO_ctrl((b),BIO_CTRL_EOF,0,NULL))
#define BIO_reset(b) ((int)BIO_ctrl((b),BIO_CTRL_RESET,0,NULL))
#define BIO_flush(b) ((int)BIO_ctrl((b),BIO_CTRL_FLUSH,0,NULL))
#define BIO_get_close(b) ((int)BIO_ctrl((b),BIO_CTRL_GET_CLOSE,0,NULL))
#define BIO_set_close(b,c) ((int)BIO_ctrl((b),BIO_CTRL_SET_CLOSE,(c),NULL))
#define BIO_set_mem_eof_return(b,v) BIO_ctrl((b),BIO_C_SET_BUF_MEM_EOF_RETURN,(v),NULL)
#define BIO_get_mem_data(b,p) BIO_ctrl((b),BIO_CTRL_INFO,0,(p))
#define BIO_get_mem_ptr(b,p) BIO_ctrl((b),BIO_C_GET_BUF_MEM_PTR,0,(p))
#define BIO_pending(b) ((int)BIO_ctrl((b),BIO_CTRL_PENDING,0,NULL))
#define BIO_wpending(b) ((int)BIO_ctrl((b),BIO_CTRL_WPENDING,0,NULL))

#ifdef __cplusplus
extern "C" {
#endif

/* Reference counts are atomic. All other operations on one BIO and method
   setup require caller serialization. Methods must outlive their BIOs. */
BIO* BIO_new(const BIO_METHOD* method);
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
typedef union bio_addr_st BIO_ADDR;
BIO_ADDR* BIO_ADDR_new(void);
void BIO_ADDR_free(BIO_ADDR* addr);
#endif
#if SHARKSSL_OSSL_ENABLE_FILE_BIO
const BIO_METHOD* BIO_s_file(void);
BIO* BIO_new_file(const char* path, const char* mode);
BIO* BIO_new_fp(FILE* file, int flags);
#endif
#if SHARKSSL_OSSL_HAS_TLS && SHARKSSL_OSSL_ENABLE_SOCKET
const BIO_METHOD* BIO_s_socket(void);
BIO* BIO_new_socket(int fd, int closeFlag);
#endif
long BIO_int_ctrl(BIO* bio, int command, long value, int arg);
int BIO_free(BIO* bio);
int BIO_up_ref(BIO* bio);
int BIO_read(BIO* bio, void* data, int size);
int BIO_write(BIO* bio, const void* data, int size);
int BIO_read_ex(BIO* bio, void* data, size_t size, size_t* transferred);
int BIO_write_ex(BIO* bio, const void* data, size_t size, size_t* transferred);
long BIO_ctrl(BIO* bio, int command, long value, void* ptr);
size_t BIO_ctrl_pending(BIO* bio);
void BIO_set_data(BIO* bio, void* data);
void* BIO_get_data(BIO* bio);
void BIO_set_init(BIO* bio, int initialized);
int BIO_get_init(BIO* bio);
void BIO_set_shutdown(BIO* bio, int closeFlag);
int BIO_get_shutdown(BIO* bio);
void BIO_set_flags(BIO* bio, int flags);
void BIO_clear_flags(BIO* bio, int flags);
int BIO_test_flags(const BIO* bio, int flags);
int BIO_get_new_index(void);
BIO_METHOD* BIO_meth_new(int type, const char* name);
void BIO_meth_free(BIO_METHOD* method);
int BIO_meth_set_read(BIO_METHOD* method, int (*callback)(BIO*, char*, int));
int BIO_meth_set_write(BIO_METHOD* method, int (*callback)(BIO*, const char*, int));
int BIO_puts(BIO* bio, const char* text);
int BIO_gets(BIO* bio, char* text, int size);
int BIO_meth_set_puts(BIO_METHOD* method, int (*callback)(BIO*, const char*));
size_t BIO_ctrl_wpending(BIO* bio);
uint64_t BIO_number_read(BIO* bio);
uint64_t BIO_number_written(BIO* bio);
int BIO_method_type(const BIO* bio);
const char* BIO_method_name(const BIO* bio);
int BIO_meth_set_read_ex(BIO_METHOD* method,
                        int (*callback)(BIO*,char*,size_t,size_t*));
int BIO_meth_set_write_ex(BIO_METHOD* method,
                         int (*callback)(BIO*,const char*,size_t,size_t*));
int BIO_meth_set_ctrl(BIO_METHOD* method,long (*callback)(BIO*,int,long,void*));
int BIO_meth_set_create(BIO_METHOD* method,int (*callback)(BIO*));
int BIO_meth_set_destroy(BIO_METHOD* method,int (*callback)(BIO*));
const BIO_METHOD* BIO_s_mem(void);
#if SHARKSSL_OSSL_ENABLE_CMS_READER
BIO* BIO_new_mem_buf(const void* data, int64_t length);
#else
BIO* BIO_new_mem_buf(const void* data, int length);
#endif


#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define BIO_free_all(b) ((void)BIO_free(b))
#define BIO_push(b,next) SHARKSSL_OSSL_UNAVAILABLE(BIO*)
#endif

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_BIO */
#if SHARKSSL_OSSL_ENABLE_CMS_READER
#define BIO_printf SharkSslOssl_BIO_printf
#ifdef __cplusplus
extern "C" {
#endif
int BIO_printf(BIO* bio, const char* format, ...);
#ifdef __cplusplus
}
#endif

#endif

#endif
