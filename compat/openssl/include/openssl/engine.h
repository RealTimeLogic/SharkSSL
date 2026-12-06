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
 *   $Id: engine.h 7111 2026-12-06 22:04:33Z wini $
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
#ifndef SHARKSSL_OPENSSL_ENGINE_H
#define SHARKSSL_OPENSSL_ENGINE_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_CMS_READER
#include <openssl/types.h>
#include <openssl/err.h>
/* No hardware engines are registered in the offline reader. */
#define ENGINE_load_builtin_engines() ((void)0)
#define ENGINE_by_id(name) SHARKSSL_OSSL_UNAVAILABLE(ENGINE*)
#define ENGINE_init(engine) SHARKSSL_OSSL_UNAVAILABLE(int)
#define ENGINE_ctrl_cmd_string(e,cmd,arg,opt) SHARKSSL_OSSL_UNAVAILABLE(int)
#define ENGINE_ctrl_cmd(e,cmd,i,p,f,opt) SHARKSSL_OSSL_UNAVAILABLE(int)
#define ENGINE_load_private_key(e,id,ui,arg) SHARKSSL_OSSL_UNAVAILABLE(EVP_PKEY*)
#define ENGINE_finish(e) SHARKSSL_OSSL_UNAVAILABLE(int)
#define ENGINE_free(e) SHARKSSL_OSSL_UNAVAILABLE(int)
#endif
#endif
