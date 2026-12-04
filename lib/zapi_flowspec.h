// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FRR_ZAPI_FLOWSPEC_H
#define FRR_ZAPI_FLOWSPEC_H

#include "lib/sha256.h"

/* ADD/DELETE body: request ID (u64), NLRI length (u16), extended community
 * length (u16), interface count (u16), NLRI, extended communities and
 * fixed-width, NUL-terminated interface names. Zero interfaces means any.
 * DELETE omits communities and interface names.
 * NOTIFY body: request ID (u64), withdraw (u8), result (u8), NLRI length
 * (u16) and NLRI. The receiver matches the latest request for that route.
 */
#define FSC_INSTALL   1
#define FSC_REMOVE    2
#define FSC_OK	      0
#define FSC_RETRY     1
#define FSC_PERMANENT 2
#define FSC_NLRI_MAX  4095
#define FSC_ECOM_MAX  4096
#define FSC_IFACE_MAX 256
#define FSC_IFACE_LEN 16

#define FSC_CHAIN "FRR-FSCONTENT"
#define FSC_ID_PREFIX "match0x"
#define FSC_ID_LEN 21

/* Use the same identifier in BGP, Zebra and the Netfilter rule comment. */
static inline void fsc_rule_id(char id[FSC_ID_LEN], const uint8_t *nlri, size_t nlri_len,
			       const uint8_t *ecommunity, size_t ecommunity_len)
{
	static const char hex[] = "0123456789abcdef";
	SHA256_CTX context;
	uint8_t digest[32];

	SHA256_Init(&context);
	SHA256_Update(&context, nlri, nlri_len);
	SHA256_Update(&context, ecommunity, ecommunity_len);
	SHA256_Final(digest, &context);
	for (size_t i = 0; i < (FSC_ID_LEN - 1) / 2; i++) {
		id[2 * i] = hex[digest[i] >> 4];
		id[2 * i + 1] = hex[digest[i] & 0x0f];
	}
	id[FSC_ID_LEN - 1] = '\0';
}

#endif
