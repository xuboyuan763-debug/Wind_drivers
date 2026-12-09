/*
 * lic_core.h —— 授权串校验（内核与用户态共用，纯 C，无内核头依赖）
 *
 * 串格式： "WD1-" + base64url(payload[24] + hmac_sha256(payload)[:12])
 *   payload[24] = magic"W1" | ver | tier | key_id(u32 BE) | issue(u32) |
 *                 expire(u32) | hwid_hash(u32) | flags | 3B pad
 * 任何一字节被改 → 签名不符；到期 → 拒绝。
 */
#ifndef _WIND_LIC_CORE_H_
#define _WIND_LIC_CORE_H_

typedef unsigned int   lic_u32;
typedef unsigned char  lic_u8;

#define LIC_MAC_LEN     12
#define LIC_PAYLOAD_LEN 24
#define LIC_TOKEN_LEN   52          /* strlen("WD1-") + base64url(36B)=48 */
#define LIC_ERR_NONE     0
#define LIC_ERR_FORMAT  -1
#define LIC_ERR_SIG     -2
#define LIC_ERR_EARLY   -3
#define LIC_ERR_EXPIRED -4

struct lic_info {
	lic_u32 key_id;
	lic_u32 issue_ts;
	lic_u32 expire_ts;
	lic_u32 hwid_hash;
	lic_u8  tier;
	lic_u8  flags;
	lic_u8  ver;
};

/*
 * 校验授权串。
 *   tok : 以 '\0' 结尾的授权串
 *   now : 当前 unix 时间（秒）
 *   out : 可空
 *   secret/key_len : 32 字节校验密钥（与签发端一致）
 * 返回 LIC_ERR_*。
 */
int lic_verify(const char *tok, unsigned long long now,
	       const lic_u8 *secret, unsigned int key_len,
	       struct lic_info *out);

/* 剩余天数；<=0 表示已过期/无效 */
int lic_remaining_days(const struct lic_info *li, unsigned long long now);

/* 供工具用：算 payload 的 MAC（写入 out 的 LIC_MAC_LEN 字节） */
void lic_mac(const lic_u8 *payload, const lic_u8 *secret, unsigned int key_len,
	     lic_u8 *out);

#endif
