#ifndef _WIND_LIC_CORE_H_
#define _WIND_LIC_CORE_H_

/*
 * 驱动侧授权校验已移除：wind.ko 不校验授权串/密钥/有效期，
 * 授权校验只保留在刷入器（tools/flasher）里。
 *
 * 这个头现在只提供通道 MAC 密钥派生所需的 HMAC-SHA256 原语，
 * 与授权本身无关。
 */

typedef unsigned int   lic_u32;
typedef unsigned char  lic_u8;

/* HMAC-SHA256，out 为 32 字节 */
void lic_hmac_sha256(const lic_u8 *key, unsigned int key_len,
		     const lic_u8 *msg, unsigned int msg_len, lic_u8 *out);

#endif