#ifndef _PAYLOAD_H_
#define _PAYLOAD_H_

#include <stdint.h>

struct wind_payload {
	const char   *kver;
	const char   *vermagic;
	unsigned int  size;
	uint8_t       nonce[12];
	const char   *b64;
};

extern const struct wind_payload wind_payloads[];
extern const int wind_payload_cnt;

#endif
