#include "globals.h"
#ifdef READER_IRDETO
#include "oscam-chk.h"
#include "oscam-time.h"
#include "reader-common.h"
#include "reader-irdeto.h"
#include "cscrypt/des.h"
#include "cscrypt/bn.h"

/* some variables for T0 protocol card */
#define T0EMM 0xD1
#define T0ECM 0xD5
#define T0GET 0xD2
/* end define */

typedef struct chid_base_date
{
	uint16_t caid;
	uint16_t acs;
	char c_code[4];
	uint32_t base;
} CHID_BASE_DATE;

struct irdeto_data
{
	int32_t t0; // A flag for T0 protocol card
	uint16_t acs;
	char country_code[4]; // irdeto country code + null terminator

	/* l2b extensions for dynamic camkey */
	bool l2b_active;
	uint8_t iv[8];
	uint8_t camkey[8];

	bool cwpk_enabled;
	bool paired;
	bool cwpk_ready;
	bool cwpk_two_key;
	uint32_t cwpk[2][32];
};

static void XRotateLeft8Byte(uint8_t *buf)
{
	int32_t k;
	uint8_t t1 = buf[7];
	uint8_t t2 = 0;

	for(k = 0; k <= 7; k++)
	{
		t2 = t1;
		t1 = buf[k];
		buf[k] = (buf[k] << 1) | (t2 >> 7);
	}
}

static void ReverseSessionKeyCrypt(const uint8_t *camkey, uint8_t *key)
{
	const uint8_t CryptTable[256] = {
		0xDA, 0x26, 0xE8, 0x72, 0x11, 0x52, 0x3E, 0x46,
		0x32, 0xFF, 0x8C, 0x1E, 0xA7, 0xBE, 0x2C, 0x29,
		0x5F, 0x86, 0x7E, 0x75, 0x0A, 0x08, 0xA5, 0x21,
		0x61, 0xFB, 0x7A, 0x58, 0x60, 0xF7, 0x81, 0x4F,
		0xE4, 0xFC, 0xDF, 0xB1, 0xBB, 0x6A, 0x02, 0xB3,
		0x0B, 0x6E, 0x5D, 0x5C, 0xD5, 0xCF, 0xCA, 0x2A,
		0x14, 0xB7, 0x90, 0xF3, 0xD9, 0x37, 0x3A, 0x59,
		0x44, 0x69, 0xC9, 0x78, 0x30, 0x16, 0x39, 0x9A,
		0x0D, 0x05, 0x1F, 0x8B, 0x5E, 0xEE, 0x1B, 0xC4,
		0x76, 0x43, 0xBD, 0xEB, 0x42, 0xEF, 0xF9, 0xD0,
		0x4D, 0xE3, 0xF4, 0x57, 0x56, 0xA3, 0x0F, 0xA6,
		0x50, 0xFD, 0xDE, 0xD2, 0x80, 0x4C, 0xD3, 0xCB,
		0xF8, 0x49, 0x8F, 0x22, 0x71, 0x84, 0x33, 0xE0,
		0x47, 0xC2, 0x93, 0xBC, 0x7C, 0x3B, 0x9C, 0x7D,
		0xEC, 0xC3, 0xF1, 0x89, 0xCE, 0x98, 0xA2, 0xE1,
		0xC1, 0xF2, 0x27, 0x12, 0x01, 0xEA, 0xE5, 0x9B,
		0x25, 0x87, 0x96, 0x7B, 0x34, 0x45, 0xAD, 0xD1,
		0xB5, 0xDB, 0x83, 0x55, 0xB0, 0x9E, 0x19, 0xD7,
		0x17, 0xC6, 0x35, 0xD8, 0xF0, 0xAE, 0xD4, 0x2B,
		0x1D, 0xA0, 0x99, 0x8A, 0x15, 0x00, 0xAF, 0x2D,
		0x09, 0xA8, 0xF5, 0x6C, 0xA1, 0x63, 0x67, 0x51,
		0x3C, 0xB2, 0xC0, 0xED, 0x94, 0x03, 0x6F, 0xBA,
		0x3F, 0x4E, 0x62, 0x92, 0x85, 0xDD, 0xAB, 0xFE,
		0x10, 0x2E, 0x68, 0x65, 0xE7, 0x04, 0xF6, 0x0C,
		0x20, 0x1C, 0xA9, 0x53, 0x40, 0x77, 0x2F, 0xA4,
		0xFA, 0x6D, 0x73, 0x28, 0xE2, 0xCD, 0x79, 0xC8,
		0x97, 0x66, 0x8E, 0x82, 0x74, 0x06, 0xC7, 0x88,
		0x1A, 0x4A, 0x6B, 0xCC, 0x41, 0xE9, 0x9D, 0xB8,
		0x23, 0x9F, 0x3D, 0xBF, 0x8D, 0x95, 0xC5, 0x13,
		0xB9, 0x24, 0x5A, 0xDC, 0x64, 0x18, 0x38, 0x91,
		0x7F, 0x5B, 0x70, 0x54, 0x07, 0xB6, 0x4B, 0x0E,
		0x36, 0xAC, 0x31, 0xE6, 0xD6, 0x48, 0xAA, 0xB4 };
	uint8_t localkey[8], tmp1, tmp2;
	int32_t idx1, idx2;

	memcpy(localkey, camkey, 8);

	for(idx1 = 0; idx1 < 8; idx1++)
	{
		for(idx2 = 0; idx2 < 8; idx2++)
		{
			tmp1 = CryptTable[key[7] ^ localkey[idx2] ^ idx1];
			tmp2 = key[0];
			key[0] = key[1];
			key[1] = key[2];
			key[2] = key[3];
			key[3] = key[4];
			key[4] = key[5];
			key[5] = key[6] ^ tmp1;
			key[6] = key[7];
			key[7] = tmp1 ^ tmp2;
		}
		XRotateLeft8Byte(localkey);
	}
}

/* ============================================================ */
/* l2b DES-CBC decrypt with add7 IV update                      */
/* ============================================================ */

static void l2b_zero_mem(void *ptr, size_t len)
{
	volatile uint8_t *p = ptr;
	while(len--)
	{
		*p++ = 0;
	}
}

static int32_t irdeto_l2b_cw_xcrc(const uint8_t *cw16)
{
	int32_t g;
	for(g = 0; g < 4; g++)
	{
		if(((cw16[g * 4] + cw16[g * 4 + 1] + cw16[g * 4 + 2]) & 0xFF) != cw16[g * 4 + 3])
			return 0;
	}
	return 1;
}

static void irdeto_l2b_des_cbc_decrypt(const uint8_t *key, uint8_t *iv, uint8_t *data, int32_t len)
{
	uint32_t schedule[32];
	uint8_t iv_tmp[8];
	uint8_t prev_block[8];
	int32_t i, k, blocks;

	if(len < 8 || (len & 7))
	{
		return;
	}

	blocks = len >> 3;
	memcpy(iv_tmp, iv, 8);
	des_set_key(key, schedule);

	for(i = 0; i < blocks; i++)
	{
		memcpy(prev_block, &data[i * 8], 8);
		des(&data[i * 8], schedule, 0);

		for(k = 0; k < 8; k++)
			data[i * 8 + k] ^= iv_tmp[k];

		{
			uint32_t carry = 0;
			for(k = 7; k >= 0; k--)
			{
				uint32_t sum = (uint32_t)prev_block[k] + (uint32_t)data[i * 8 + k] + carry;
				iv_tmp[k] = (uint8_t)sum;
				carry = sum >> 8;
			}
		}
	}

	memcpy(iv, iv_tmp, 8);
	l2b_zero_mem(schedule, sizeof(schedule));
	l2b_zero_mem(iv_tmp, sizeof(iv_tmp));
	l2b_zero_mem(prev_block, sizeof(prev_block));
}

static int32_t irdeto_l2b_rsa_mod_exp(uint8_t *result, uint32_t result_len,
											const uint8_t *modulus, uint32_t mod_len,
											const uint8_t *exponent, uint32_t exp_len)
{
	int32_t rc = ERROR;

	if(mod_len == 0 || result_len == 0 || exp_len == 0 || mod_len > result_len)
	{
		return ERROR;
	}

	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *bn_base = BN_new();
	BIGNUM *bn_exp = BN_new();
	BIGNUM *bn_mod = BN_new();
	BIGNUM *bn_result = BN_new();

	if(!ctx || !bn_base || !bn_exp || !bn_mod || !bn_result)
	{
		goto cleanup;
	}
	if(!BN_bin2bn(modulus, mod_len, bn_mod) || BN_is_zero(bn_mod) ||
	   !BN_bin2bn(exponent, exp_len, bn_exp) ||
	   !BN_bin2bn(result, result_len, bn_base))
	{
		goto cleanup;
	}
	if(BN_cmp(bn_base, bn_mod) >= 0)
	{
		goto cleanup;
	}
	if(!BN_mod_exp(bn_result, bn_base, bn_exp, bn_mod, ctx))
	{
		goto cleanup;
	}
	{
		int32_t result_bytes = (BN_num_bits(bn_result) + 7) / 8;
		if(result_bytes < 0 || result_bytes > (int32_t)result_len)
		{
			goto cleanup;
		}
		memset(result, 0, result_len);
		if(result_bytes > 0)
		{
			BN_bn2bin(bn_result, result + (result_len - result_bytes));
		}
	}
	rc = OK;

cleanup:
	BN_clear_free(bn_base);
	BN_clear_free(bn_exp);
	BN_clear_free(bn_mod);
	BN_clear_free(bn_result);
	BN_CTX_free(ctx);
	return rc;
}

static bool irdeto_l2b_build_challenge_block(uint8_t *out, const uint8_t *signkey)
{
	int32_t i;

	out[0] = 0x00;
	out[1] = 0x02;
	/* PKCS#1 v1.5 type-2 padding: 21 non-zero random bytes (offset 2-22) */
	if(!get_secure_random_bytes(out + 2, 0x15))
	{
		l2b_zero_mem(out, 0x40);
		return false;
	}
	for(i = 2; i < 0x17; i++)
	{
		while(out[i] == 0x00)
		{
			if(!get_secure_random_bytes(&out[i], 1))
			{
				l2b_zero_mem(out, 0x40);
				return false;
			}
		}
	}
	out[0x17] = 0x00; /* separator at offset 0x17 */
	memcpy(out + 0x18, signkey, 0x10); /* signkey 16 bytes (offset 0x18-0x27) */
	if(!get_secure_random_bytes(out + 0x28, 0x18)) /* random 24 bytes (offset 0x28-0x3F) */
	{
		l2b_zero_mem(out, 0x40);
		return false;
	}
	return true;
}

/*
 * T0 IPRCiLayer challenge checksum: start with 0x55 for L2B (P1=0x01) or
 * 0x54 for L2A (P1=0x00), then XOR all 64 challenge bytes.
 * Equivalent to XOR(D2 50 P1 00 41 || challenge[0..63]) ^ 0x97.
 */
static uint8_t irdeto_l2b_challenge_checksum(const uint8_t *challenge, uint8_t seed)
{
	uint8_t checksum = seed;
	int32_t i;

	for(i = 0; i < 0x40; i++)
	{
		checksum ^= challenge[i];
	}
	return checksum;
}

/*
 * 6-round DES CamKey derivation from 24-byte challenge tail and 24-byte response tail.
 *
 * Buffer: 48 bytes = 6 x 8-byte blocks
 *   block0..2 = challenge_tail[0..23]
 *   block3..5 = response_tail[0..23]
 *
 * For each round (1-indexed):
 *   1. des_ecb_decrypt(block_i, des_key, 8) -- in-place
 *   2. For each byte i in block:
 *      - if round % 3 == 0: mix = magic[i]  (blocks 3 and 6)
 *      - else:              mix = next block (raw)
 *      - x = mix ^ DES_output[i]
 *      - magic[i] ^= x
 *      - block_i[i] = x
 *
 * Final CamKey = block2 ^ block5 (first 8 bytes of the 3-block permutation).
 */
static void irdeto_l2b_derive_camkey(uint8_t camkey_out[8], const uint8_t challenge_tail[24],
										   const uint8_t response_tail[24], const uint8_t des_key[8])
{
	uint8_t key48[48];
	uint8_t magic[8];
	int32_t round, i;

	memcpy(key48, challenge_tail, 24);
	memcpy(key48 + 24, response_tail, 24);
	memcpy(magic, des_key, 8);

	for(round = 1; round <= 6; round++)
	{
		uint8_t *cur_block = key48 + (round - 1) * 8;

		des_ecb_decrypt(cur_block, des_key, 8);

		for(i = 0; i < 8; i++)
		{
			uint8_t mix;
			if(round % 3 == 0)
			{
				/* Blocks 3 and 6: mix = magic[i] */
				mix = magic[i];
			}
			else
			{
				/* Blocks 1,2,4,5: mix = next block (raw, not yet DES-processed) */
				mix = key48[round * 8 + i];
			}

			uint8_t x = mix ^ cur_block[i];
			magic[i] ^= x;
			cur_block[i] = x;
		}
	}

	for(i = 0; i < 8; i++)
	{
		camkey_out[i] = key48[i + 16] ^ key48[i + 40];
	}

	l2b_zero_mem(key48, sizeof(key48));
	l2b_zero_mem(magic, sizeof(magic));
}

static time_t chid_date(struct s_reader *reader, uint32_t date, char *buf, int32_t l)
{
	// Irdeto date starts 01.08.1997 which is
	// 870393600 seconds in unix calendar time
	//
	// The above might not be true for all Irdeto card
	// we need to find a way to identify cards to set the base date
	// like we did for NDS
	//
	// this is the known default value.

	uint32_t date_base;

	if((reader->caid >> 8) == 0x06)
	{
		date_base = 946598400L; // this is actually 31.12.1999, 00:00 default for irdeto card
	}
	else
	{
		date_base = 870393600L; // this is actually 01.08.1997, 00:00 default for betacrypt cards
	}

		// CAID,  ACS,  Country, base date			D. M.   Y, h : m
	CHID_BASE_DATE table[] = {
		{0x0616, 0x0608, "ITA", 944110500L},	// 01.12.1999, 23.55	//nitegate
		{0x0647, 0x0005, "ITA", 946598400L},	// 31.12.1999, 00:00	//Redlight irdeto
		{0x0664, 0x0608, "TUR", 946598400L},	// 31.12.1999, 00:00
		{0x0624, 0x0006, "CZE", 946598400L},	// 30.12.1999, 16:00	//skyklink irdeto
		{0x0624, 0x0006, "SVK", 946598400L},	// 30.12.1999, 16:00	//skyklink irdeto
		{0x0666, 0x0006, "SVK", 946598400L},	// 30.12.1999, 16:00	//cslink irdeto
		{0x0668, 0x0006, "SVK", 946598400L},	// 30.12.1999, 00:00	//Towercom Irdeto
		{0x0666, 0x0006, "CZE", 946598400L},	// 30.12.1999, 16:00	//cslink irdeto
		{0x0653, 0x0608, "HUN", 946598400L},	// 31.12.1999, 00:00	//upc ice irdeto
		{0x0653, 0x0005, "HUN", 946598400L},	// 31.12.1999, 00:00	//upc ice irdeto
		{0x0650, 0x0608, "AUT", 946598400L},	// 31.12.1999, 00:00	//orf P410 irdeto
		{0x0650, 0x0005, "AUT", 946598400L},	// 31.12.1999, 00:00	//orf P410 irdeto
		{0x0648, 0x0608, "AUT", 946598400L},	// 31.12.1999, 00:00	//orf ice irdeto
		{0x0648, 0x0005, "AUT", 946598400L},	// 31.12.1999, 00:00	//orf ice irdeto
		{0x0627, 0x0608, "EGY", 946598400L},	// 30.12.1999, 16:00
		{0x0602, 0x0606, "NLD", 946598400L},	// 31.12.1999, 08:00	//Ziggo irdeto caid: 0602, acs: 6.06
		{0x0602, 0x0505, "NLD", 946598400L},	// 31.12.1999, 00:00	//Ziggo irdeto caid: 0602, acs: 5.05
		{0x0606, 0x0005, "NLD", 946598400L},	// 31.12.1999, 00:00	//Caiway irdeto card caid: 0606, acs: 0.05
		{0x0606, 0x0605, "NLD", 946598400L},	// 31.12.1999, 00:00	//Caiway irdeto card caid: 0606, acs: 6.05
		{0x0606, 0x0606, "NLD", 946598400L},	// 31.12.1999, 00:00	//Caiway irdeto card caid: 0606, acs: 6.06
		{0x0606, 0x0006, "ZAF", 946598400L},	// 31.12.1999, 00:00	//dstv irdeto
		{0x0604, 0x1541, "GRC", 977817600L},	// 26.12.2000, 00:00
		{0x0604, 0x1542, "GRC", 977817600L},	// 26.12.2000, 00:00
		{0x0604, 0x1543, "GRC", 977817600L},	// 26.12.2000, 00:00
		{0x0604, 0x1544, "GRC", 977817600L},	// 26.12.2000, 17:00
		{0x0604, 0x0608, "EGY", 999993600L},	// 08.09.2001, 17:00
		{0x0604, 0x0606, "EGY", 1003276800L},	// 16.10.2001, 17:00
		{0x0604, 0x0605, "GRC", 1011052800L},	// 15.01.2002, 00:00	//nova irdeto
		{0x0604, 0x0606, "GRC", 1011052800L},	// 15.01.2002, 00:00	//nova irdeto
		{0x0604, 0x0607, "GRC", 1011052800L},	// 15.01.2002, 00:00	//nova irdeto
		{0x0604, 0x0608, "GRC", 1011052800L},	// 15.01.2002, 00:00	//nova irdeto
		{0x0604, 0x0005, "GRC", 1011052800L},	// 15.01.2002, 00:00	//mova irdeto
		{0x0604, 0x0606, "NLD", 1066089600L},	// 14.10.2003, 00:00
		{0x0610, 0x0608, "NLD", 1066089600L},	// 14.10.2003, 00:00	//Ziggo irdeto caid: 0610, acs: 6.08
		{0x0604, 0x0608, "NLD", 1066089600L},	// 14.10.2003, 00:00	//Ziggo irdeto caid: 0604, acs: 6.08
		{0x0604, 0x0605, "NLD", 1066089600L},	// 14.10.2003, 00:00	//Ziggo irdeto caid: 0604, acs: 6.05
		{0x0604, 0x0005, "NLD", 1066089600L},	// 14.10.2003, 00:00	//Ziggo irdeto caid: 0604, acs: 0.05
		{0x0628, 0x0606, "MCR", 1159574400L},	// 29.09.2006, 00:00
		{0x0652, 0x0005, "MCR", 1206662400L},	// 28.03.2008, 00:00	//Raduga caid:0652, acs: 0.05
		{0x0652, 0x0608, "MCR", 1206662400L},	// 28.03.2008, 00:00	//Raduga caid:0652, acs: 6.08
		{0x0, 0x0, "", 0L}
	};

	// now check for specific providers base date
	int32_t i = 0;
	struct irdeto_data *csystem_data = reader->csystem_data;

	while(table[i].caid)
	{
		if((reader->caid == table[i].caid) && (csystem_data->acs == table[i].acs)
			&& (!memcmp(csystem_data->country_code, table[i].c_code, 3)))
		{
			date_base = table[i].base;
			break;
		}
		i++;
	}

	time_t ut = date_base + date * (24 * 3600);
	if(buf)
	{
		struct tm t;
		cs_gmtime_r(&ut, &t);
		l = 27;
		snprintf(buf, l, "%04d/%02d/%02d", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday);
	}
	return (ut);
}

static int32_t irdeto_do_cmd(struct s_reader *reader, uint8_t *buf, uint16_t good, uint8_t *cta_res, uint16_t *p_cta_lr)
{
	int32_t rc;
	if((rc = reader_cmd2icc(reader, buf, buf[4] + 5, cta_res, p_cta_lr)))
	{
		return (rc); // result may be 0 (success) or negative
	}

	if(*p_cta_lr < 2 || *p_cta_lr > CTA_RES_LEN)
	{
		return (0x7F7F); // this should never happen
	}

	return (good != b2i(2, cta_res + *p_cta_lr - 2));
}

static bool irdeto_t0_validate_frame(const uint8_t *resp, uint16_t resp_len,
									 uint8_t advertised_len, uint16_t *status_out)
{
	if(status_out)
	{
		*status_out = 0;
	}
	if(resp_len != (uint16_t)(advertised_len + 2) || resp_len < 6 || resp_len > CTA_RES_LEN)
	{
		return false;
	}
	if(b2i(2, resp + resp_len - 2) != 0x9000)
	{
		return false;
	}
	if(status_out)
	{
		*status_out = (uint16_t)b2i(2, resp + 2);
	}
	return true;
}

enum irdeto_pairing_rc
{
	IRDETO_PAIR_IO_ERROR = -1,
	IRDETO_PAIR_OK       = 0,
	IRDETO_PAIR_REJECTED = 1,
};

/* Samur's logical pairing commands use the normal T14 framing. T0 adds
 * an XOR checksum, maps CLA/INS, then fetches the framed response. */
static enum irdeto_pairing_rc irdeto_pairing_cmd(struct s_reader *reader, const uint8_t logical[9],
		uint8_t *response, uint16_t *response_length, uint16_t *status_out)
{
	const struct irdeto_data *csystem_data = reader->csystem_data;
	uint8_t cmd[10];
	memcpy(cmd, logical, 9);
	*response_length = 0;
	if(status_out)
	{
		*status_out = 0;
	}
	if(!csystem_data->t0)
	{
		if(reader_cmd2icc(reader, cmd, cmd[4] + 5, response, response_length) ||
		   *response_length < 2 || *response_length > CTA_RES_LEN)
		{
			return IRDETO_PAIR_IO_ERROR;
		}
		uint16_t status = (uint16_t)b2i(2, response + *response_length - 2);
		if(status_out)
		{
			*status_out = status;
		}
		return status == 0 ? IRDETO_PAIR_OK : IRDETO_PAIR_REJECTED;
	}

	cmd[9] = 0x3e;
	for(size_t i = 0; i < 9; i++)
	{
		cmd[9] ^= cmd[i];
	}
	cmd[0] -= 0x30;
	cmd[1] <<= 1;
	cmd[4]++;
	if(reader_cmd2icc(reader, cmd, sizeof(cmd), response, response_length) ||
	   *response_length < 2 || *response_length > CTA_RES_LEN)
	{
		return IRDETO_PAIR_IO_ERROR;
	}
	uint8_t sw1 = response[*response_length - 2];
	uint8_t answer_length = response[*response_length - 1];
	if((sw1 != 0x90 && sw1 != 0x61) || answer_length == 0 || answer_length + 2 > CTA_RES_LEN)
	{
		return IRDETO_PAIR_IO_ERROR;
	}
	uint8_t get_response[] = { cmd[0], 0xfe, 0, 0, answer_length };
	uint16_t status = 0;
	*response_length = 0;
	if(reader_cmd2icc(reader, get_response, sizeof(get_response), response, response_length) ||
	   !irdeto_t0_validate_frame(response, *response_length, answer_length, &status))
	{
		return IRDETO_PAIR_IO_ERROR;
	}
	if(status_out)
	{
		*status_out = status;
	}
	return status == 0 ? IRDETO_PAIR_OK : IRDETO_PAIR_REJECTED;
}

static int32_t irdeto_pairing_init(struct s_reader *reader)
{
	struct irdeto_data *csystem_data = reader->csystem_data;
	csystem_data->cwpk_enabled = false;
	csystem_data->paired = false;
	csystem_data->cwpk_ready = false;
	csystem_data->cwpk_two_key = false;
	l2b_zero_mem(csystem_data->cwpk, sizeof(csystem_data->cwpk));
	if(!reader->nuid_length)
	{
		return OK;
	}
	if(reader->nuid_length != sizeof(reader->nuid))
	{
		rdr_log(reader, "NUID must contain four bytes");
		return ERROR;
	}
	csystem_data->cwpk_enabled = true;

	def_resp;
	uint8_t cmd[] = { 0x02, 0x51, 0x01, 0x03, 0x04, 0, 0, 0, 0 };
	uint16_t pair_status = 0;
	memcpy(cmd + 5, reader->nuid, sizeof(reader->nuid));
	rdr_log_sensitive(reader, "PairingID: {%02X%02X%02X%02X}",
		reader->nuid[0], reader->nuid[1], reader->nuid[2], reader->nuid[3]);
	enum irdeto_pairing_rc rc = irdeto_pairing_cmd(reader, cmd, cta_res, &cta_lr, &pair_status);
	if(rc == IRDETO_PAIR_IO_ERROR)
	{
		rdr_log(reader, "pairing setup command (0x51) communication error");
		return ERROR;
	}
	if(rc == IRDETO_PAIR_REJECTED)
	{
		rdr_log_dbg(reader, D_READER, "pairing setup command (0x51) returned status %04X", pair_status);
	}
	cmd[1] = 0x50;
	cmd[3] = 0;
	pair_status = 0;
	rc = irdeto_pairing_cmd(reader, cmd, cta_res, &cta_lr, &pair_status);
	if(rc == IRDETO_PAIR_IO_ERROR)
	{
		rdr_log(reader, "pairing check command (0x50) communication error");
		return ERROR;
	}
	csystem_data->paired = (rc == IRDETO_PAIR_OK);
	if(csystem_data->paired)
	{
		rdr_log(reader, "paired box and card");
		int32_t anspadd = csystem_data->t0 ? 8 : 0;
		if(cta_lr >= anspadd + 16 + 2)
		{
			char ecwpk[33];
			rdr_log_dbg_sensitive(reader, D_READER, "PairingID (eCWPK): {%s}",
				cs_hexdump(0, cta_res + anspadd, 16, ecwpk, sizeof(ecwpk)));
		}
	}
	else
	{
		rdr_log(reader, "card is not paired or is in an unpaired box (status=%04X)", pair_status);
	}

	if(reader->irdeto_cwekey_length == sizeof(reader->irdeto_cwekey))
	{
		des_set_key(reader->irdeto_cwekey, csystem_data->cwpk[0]);
		des_set_key(reader->irdeto_cwekey + 8, csystem_data->cwpk[1]);
		csystem_data->cwpk_two_key = array_has_nonzero_byte(reader->irdeto_cwekey + 8, 8) != 0;
		csystem_data->cwpk_ready = true;
	}
	if(csystem_data->paired && !csystem_data->cwpk_ready)
	{
		rdr_log(reader, "ERROR: irdeto_cwekey is not set, can not decrypt CW");
		return ERROR;
	}
	return OK;
}

/* Called after the session layer, before checksum validation/copying. */
static void irdeto_log_cw_tweaking(const struct irdeto_data *csystem_data, struct s_ecm_answer *ea, uint8_t mode)
{
	if(!csystem_data->cwpk_enabled &&
	   (mode == 0x36 || mode == 0x37 || mode == 0x24 || mode == 0x25))
	{
		snprintf(ea->msglog, MSGLOGSIZE, "cw needs tweaking");
	}
}

static int32_t irdeto_cwpk_decrypt(struct s_reader *reader, uint8_t mode, uint8_t cw[16])
{
	const struct irdeto_data *csystem_data = reader->csystem_data;
	if(!csystem_data->cwpk_enabled)
	{
		return OK;
	}
	mode &= 0x06;
	if(mode == 0 || (mode == 2 && !csystem_data->paired))
	{
		return OK;
	}
	if(!csystem_data->cwpk_ready)
	{
		rdr_log(reader, "irdeto_cwekey is required for ECM reply mode %02X", mode);
		return ERROR;
	}
	for(size_t offset = 0; offset < 16; offset += 8)
	{
		uint8_t *block = cw + offset;
		des(block, csystem_data->cwpk[mode == 6 ? 1 : 0], 0);
		if(mode == 2 && csystem_data->cwpk_two_key)
		{
			des(block, csystem_data->cwpk[1], 1);
			des(block, csystem_data->cwpk[0], 0);
			if(reader->swapecmreply)
			{
				uint8_t first_half[4];
				memcpy(first_half, block, sizeof(first_half));
				memcpy(block, block + 4, sizeof(first_half));
				memcpy(block + 4, first_half, sizeof(first_half));
			}
		}
	}
	return OK;
}

#define reader_chk_cmd(cmd, l) { if (reader_cmd2icc(reader, cmd, sizeof(cmd), cta_res, &cta_lr)) return ERROR; if (l && (cta_lr!=l)) return ERROR; }

static int32_t irdeto_t0_get_resp(struct s_reader *reader, const uint8_t *cmd, size_t cmd_len,
								  uint8_t get_cla, uint8_t get_p1, uint8_t get_p2,
								  uint8_t *cta_res, uint16_t *p_cta_lr, uint16_t min_len)
{
	uint8_t get_resp[] = { get_cla, 0xFE, get_p1, get_p2, 0x00 };
	*p_cta_lr = 0;
	if(reader_cmd2icc(reader, cmd, (int32_t)cmd_len, cta_res, p_cta_lr) ||
	   *p_cta_lr < 2 || *p_cta_lr > CTA_RES_LEN)
	{
		return ERROR;
	}
	uint8_t sw1 = cta_res[*p_cta_lr - 2];
	uint8_t anslength = cta_res[*p_cta_lr - 1];
	if((sw1 != 0x90 && sw1 != 0x61) || anslength == 0 || anslength + 2 > CTA_RES_LEN)
	{
		return ERROR;
	}
	get_resp[4] = anslength;
	*p_cta_lr = 0;
	if(reader_cmd2icc(reader, get_resp, sizeof(get_resp), cta_res, p_cta_lr) ||
	   *p_cta_lr != (uint16_t)(anslength + 2) || *p_cta_lr < min_len)
	{
		return ERROR;
	}
	return OK;
}

static int32_t irdeto_card_init_provider(struct s_reader *reader)
{
	def_resp;
	int32_t i, p;
	uint8_t buf[256] = {0};
	struct irdeto_data *csystem_data = reader->csystem_data;

	uint8_t sc_T14GetProvider[] = { 0x02, 0x03, 0x03, 0x00, 0x00 };
	uint8_t sc_T0Prov[] = { 0xD2, 0x06, 0x03, 0x00, 0x01, 0x3C };

	/*
	 * Provider
	 */
	memset(reader->prid, 0xff, sizeof(reader->prid));

	for(buf[0] = i = p = 0; i < reader->nprov && i < CS_MAXPROV; i++)
	{
		int32_t anspadd = 0;
		if(csystem_data->t0 == 1)
		{
			anspadd = 8;
			sc_T0Prov[3] = i;
			if(irdeto_t0_get_resp(reader, sc_T0Prov, sizeof(sc_T0Prov), T0GET, 0x00, (uint8_t)i,
								  cta_res, &cta_lr, (uint16_t)(anspadd + 4 + 2)) != OK)
			{
				return ERROR;
			}
			uint16_t prov_status = 0;
			if(!irdeto_t0_validate_frame(cta_res, cta_lr, (uint8_t)(cta_lr - 2), &prov_status) ||
			   prov_status != 0x0000)
			{
				rdr_log(reader, "provider %d T0 query failed (lr=%u, status=%04X)", i, cta_lr, prov_status);
				return ERROR;
			}
			sc_T0Prov[5]++;
		}
		else
		{
			sc_T14GetProvider[3] = i;
			cta_lr = 0;
			if(irdeto_do_cmd(reader, sc_T14GetProvider, 0, cta_res, &cta_lr) != 0)
			{
				rdr_log(reader, "provider %d T14 query failed (lr=%u)", i, cta_lr);
				return ERROR;
			}
		}

		if(((cta_lr == 26) && ((!(i & 1)) || (cta_res[0] != 0xf))) || (csystem_data->t0 == 1))
		{
			reader->prid[i][4] = p++;

			// maps the provider id for Betacrypt from FFFFFF to 000000,
			// fixes problems with cascading CCcam and OSCam
			if(caid_is_betacrypt(reader->caid))
			{
				memset(&reader->prid[i][0], 0, 4);
			}
			else
			{
				memcpy(&reader->prid[i][0], cta_res + anspadd, 4);
			}

			if(!memcmp(cta_res + anspadd + 1, &reader->hexserial, 3))
			{
				reader->prid[i][3] = 0xFF;
			}

			snprintf((char *) buf + cs_strlen((char *)buf), sizeof(buf) - cs_strlen((char *)buf), ",%06x", b2i(3, &reader->prid[i][1]));
		}
		else
		{
			reader->prid[i][0] = 0xf;
		}
	}

	if(p)
	{
		rdr_log_sensitive(reader, "active providers: %d {(%s)}", p, buf + 1);
	}

	return OK;
}

/* ============================================================ */
/* l2b card_init - DynCamKey / IPRCiLayer / RSA / DES CamKey    */
/* ============================================================ */
enum irdeto_t0_rc
{
	IRDETO_T0_IO_ERROR = -1,
	IRDETO_T0_OK       = 0,
	IRDETO_T0_REJECTED = 1,
};

/* Internal return codes for T=0 L2B -> L2A -> classic fallback. */
#define IRDETO_LAYER2A_REQUIRED (-2)
#define IRDETO_CLASSIC_FALLBACK (-3)

static enum irdeto_t0_rc irdeto_t0_cmd_get_resp(struct s_reader *reader, const uint8_t *cmd, uint16_t good,
												uint8_t get_cla, uint8_t get_p1,
												uint8_t *cta_res, uint16_t *p_cta_lr, int32_t min_len,
												bool required)
{
	uint8_t get_resp[] = { get_cla, 0xFE, get_p1, 0x00, 0x00 };

	*p_cta_lr = 0;
	int32_t rc = reader_cmd2icc(reader, cmd, cmd[4] + 5, cta_res, p_cta_lr);
	if(rc || *p_cta_lr < 2 || *p_cta_lr > CTA_RES_LEN)
	{
		rdr_log(reader, "l2b T0 cmd %02X %02X failed (rc=%d, lr=%u)",
				cmd[0], cmd[1], rc, *p_cta_lr);
		return IRDETO_T0_IO_ERROR;
	}

	uint16_t sw = (uint16_t)b2i(2, cta_res + *p_cta_lr - 2);
	if((sw >> 8) != 0x90 && (sw >> 8) != 0x61)
	{
		if(required)
		{
			rdr_log(reader, "l2b T0 cmd %02X %02X returned error SW %04X",
					cmd[0], cmd[1], sw);
		}
		else
		{
			rdr_log_dbg(reader, D_READER, "l2b optional T0 cmd %02X %02X returned SW %04X",
						cmd[0], cmd[1], sw);
		}
		return IRDETO_T0_REJECTED;
	}
	int32_t anslength = cta_res[*p_cta_lr - 1];
	if(anslength == 0 || anslength + 2 > CTA_RES_LEN)
	{
		rdr_log(reader, "l2b T0 cmd %02X %02X invalid response length %d (SW=%04X)",
				cmd[0], cmd[1], anslength, sw);
		return IRDETO_T0_IO_ERROR;
	}

	get_resp[4] = (uint8_t)anslength;
	*p_cta_lr = 0;
	uint16_t status = 0;
	rc = reader_cmd2icc(reader, get_resp, sizeof(get_resp), cta_res, p_cta_lr);
	if(rc || !irdeto_t0_validate_frame(cta_res, *p_cta_lr, (uint8_t)anslength, &status))
	{
		rdr_log(reader, "l2b T0 cmd %02X %02X GET RESPONSE failed (rc=%d, lr=%u, expected=%d)",
				cmd[0], cmd[1], rc, *p_cta_lr, anslength + 2);
		return IRDETO_T0_IO_ERROR;
	}

	if(status != 0x0000)
	{
		if(required)
		{
			rdr_log(reader, "l2b T0 cmd %02X %02X rejected (SW=%04X, status=%04X)",
					cmd[0], cmd[1], sw, status);
		}
		else
		{
			rdr_log_dbg(reader, D_READER, "l2b optional T0 cmd %02X %02X rejected (SW=%04X, status=%04X)",
						cmd[0], cmd[1], sw, status);
		}
		return IRDETO_T0_REJECTED;
	}

	if(*p_cta_lr < (uint16_t)min_len)
	{
		if(required)
		{
			rdr_log(reader, "l2b T0 cmd %02X %02X response too short (lr=%u, min=%d)",
					cmd[0], cmd[1], *p_cta_lr, min_len);
			return IRDETO_T0_IO_ERROR;
		}
		rdr_log_dbg(reader, D_READER, "l2b optional T0 cmd %02X %02X short response (lr=%u, min=%d)",
					cmd[0], cmd[1], *p_cta_lr, min_len);
		return IRDETO_T0_REJECTED;
	}

	if(good && good != sw)
	{
		rdr_log_dbg(reader, D_READER, "l2b T0 cmd %02X %02X returned SW %04X (expected %04X, status=%04X)",
					cmd[0], cmd[1], sw, good, status);
	}

	return IRDETO_T0_OK;
}

static int32_t irdeto_card_init_l2b(struct s_reader *reader, ATR *newatr)
{
	def_resp;
	get_atr;
	cta_lr = 0;
	uint8_t ascii_serial[11] = { 0 };
	uint8_t sc_T0_Cmd[] = { T0GET, 0xFE, 0x00, 0x00, 0x00 };
	int32_t anspadd = 0, t0 = 0;

	/* ATR / protocol detection */
	if(!memcmp(atr + 4, "IRDETO", 6))
	{
		t0 = 0;
	}
	else
	{
		if((!memcmp(atr + 5, "IRDETO", 6)) ||
		   (((atr[6] == 0xC4) && (atr[9] == 0x8F) && (atr[10] == 0xF1)) && reader->force_irdeto))
		{
			t0 = 1;
			anspadd = 8;
			rdr_log(reader, "Hist. Bytes: %.*s", atr_size > 5 ? (int)(atr_size - 5) : 0, atr + 5);
		}
		else
		{
			return ERROR;
		}
	}

	if(reader->l2b_signkey_length != 0x10 || !array_has_nonzero_byte(reader->l2b_signkey, 0x10))
	{
		rdr_log(reader, "l2b_signkey must be a non-zero 16-byte key in config");
		return ERROR;
	}

	if(reader->rsa_mod_length != 0x40 || !array_has_nonzero_byte(reader->rsa_mod, 0x40))
	{
		rdr_log(reader, "l2b_signkey requires a 64-byte rsakey in config");
		return ERROR;
	}

	if(reader->rsa_mod[0] == 0 || (reader->rsa_mod[0x3F] & 1) == 0)
	{
		rdr_log(reader, "l2b_signkey requires a valid odd 64-byte RSA modulus in rsakey (not static CamKeyData)");
		return ERROR;
	}

	if(!t0 && (reader->l2b_deskey_length != sizeof(reader->l2b_deskey) ||
			   !array_has_nonzero_byte(reader->l2b_deskey, sizeof(reader->l2b_deskey))))
	{
		rdr_log(reader, "l2b: l2b_deskey must be a non-zero 8-byte key (16 hex chars) in config");
		return ERROR;
	}

	if(!cs_malloc(&reader->csystem_data, sizeof(struct irdeto_data)))
	{
		return ERROR;
	}
	struct irdeto_data *csystem_data = reader->csystem_data;
	csystem_data->t0 = t0;
	csystem_data->l2b_active = true;
	memset(csystem_data->iv, 0, 8);

	rdr_log(reader, "detect irdeto card");

	/* T0 initialization sequence:
	 * Sends optional initial/state/detail/owner queries, mandatory ASCII/HEX
	 * serial and Country/CAID queries, followed by optional card-file and
	 * register reads before pairing and the IPRCi exchange.
	 * Optional steps abort on transport/framing errors, but continue if cleanly
	 * rejected by the card; mandatory queries require logical status 0000.
	 */
	if(t0 == 1)
	{
		enum irdeto_t0_rc t0rc;

		/* D0 06 00 00 01 3D -> 90 0D (optional init command, uses D0 not D2) */
		uint8_t sc_T0Init1[] = { 0xD0, 0x06, 0x00, 0x00, 0x01, 0x3D };
		if(irdeto_t0_cmd_get_resp(reader, sc_T0Init1, 0x900D, 0xD0, 0x00, cta_res, &cta_lr, 6, false) == IRDETO_T0_IO_ERROR)
		{
			return ERROR;
		}

		/* D2 42 00 00 01 1D -> 90 19 (optional state read / cmd21) */
		uint8_t sc_T0Init2[] = { 0xD2, 0x42, 0x00, 0x00, 0x01, 0x1D };
		if(irdeto_t0_cmd_get_resp(reader, sc_T0Init2, 0x9019, T0GET, 0x00, cta_res, &cta_lr, 6, false) == IRDETO_T0_IO_ERROR)
		{
			return ERROR;
		}

		/* D2 3C 00 00 01 22 -> 90 15 (optional SC details) */
		uint8_t sc_T0SCDetails[] = { 0xD2, 0x3C, 0x00, 0x00, 0x01, 0x22 };
		t0rc = irdeto_t0_cmd_get_resp(reader, sc_T0SCDetails, 0x9015, T0GET, 0x00, cta_res, &cta_lr, anspadd + 6 + 2, false);
		if(t0rc == IRDETO_T0_IO_ERROR)
		{
			return ERROR;
		}
		if(t0rc == IRDETO_T0_OK)
		{
			rdr_log(reader, "Irdeto SC %0x version %0x revision %0x, patch level %0x",
					cta_res[anspadd], cta_res[1 + anspadd], cta_res[2 + anspadd], cta_res[5 + anspadd]);
		}

		/* D2 3E 00 00 01 23 -> 90 0B (optional Owner ID) */
		uint8_t sc_T0OwnerID[] = { 0xD2, 0x3E, 0x00, 0x00, 0x01, 0x23 };
		if(irdeto_t0_cmd_get_resp(reader, sc_T0OwnerID, 0x900B, T0GET, 0x00, cta_res, &cta_lr, 6, false) == IRDETO_T0_IO_ERROR)
		{
			return ERROR;
		}

		/* D2 00 03 00 01 3F -> 90 1D (mandatory ASCII serial) */
		uint8_t sc_T0Ascii[] = { 0xD2, 0x00, 0x03, 0x00, 0x01, 0x3F };
		if(irdeto_t0_cmd_get_resp(reader, sc_T0Ascii, 0x901D, T0GET, 0x00, cta_res, &cta_lr, anspadd + 10 + 2, true) != IRDETO_T0_OK)
		{
			return ERROR;
		}
		memcpy(ascii_serial, cta_res + anspadd, 10);
		ascii_serial[10] = 0;

		/* D2 02 03 00 01 3E -> 90 19 (mandatory HEX serial) */
		uint8_t sc_T0Hex[] = { 0xD2, 0x02, 0x03, 0x00, 0x01, 0x3E };
		if(irdeto_t0_cmd_get_resp(reader, sc_T0Hex, 0x9019, T0GET, 0x00, cta_res, &cta_lr, anspadd + 16 + 2, true) != IRDETO_T0_OK)
		{
			return ERROR;
		}
		if(cta_res[10 + anspadd] > CS_MAXPROV)
		{
			rdr_log(reader, "l2b: invalid provider count %u (max %d)", cta_res[10 + anspadd], CS_MAXPROV);
			return ERROR;
		}
		reader->nprov = cta_res[10 + anspadd];
		memcpy(reader->hexserial, cta_res + 12 + anspadd, 4);

		/* D2 04 00 00 01 3E -> 90 19 (mandatory Country code / CAID) */
		uint8_t sc_T0Country[] = { 0xD2, 0x04, 0x00, 0x00, 0x01, 0x3E };
		if(irdeto_t0_cmd_get_resp(reader, sc_T0Country, 0x9019, T0GET, 0x00, cta_res, &cta_lr, anspadd + 16 + 2, true) != IRDETO_T0_OK)
		{
			return ERROR;
		}
		csystem_data->acs = (cta_res[0 + anspadd] << 8) | cta_res[1 + anspadd];
		reader->caid = (cta_res[5 + anspadd] << 8) | cta_res[6 + anspadd];
		memcpy(csystem_data->country_code, cta_res + 13 + anspadd, 3);
		csystem_data->country_code[3] = 0;
		rdr_log(reader, "caid: %04X, acs: %x.%02x, country code: %s",
				reader->caid, csystem_data->acs >> 8, csystem_data->acs & 0xff,
				csystem_data->country_code);
		rdr_log_sensitive(reader, "providers: %d, ascii serial: {%s}, hex serial: {%02X%02X%02X}, hex base: {%02X}",
				reader->nprov, ascii_serial, reader->hexserial[0], reader->hexserial[1], reader->hexserial[2], reader->hexserial[3]);

		/* D2 10 00 00 01 34 -> 90 49 (optional Card file) */
		uint8_t sc_T0CFile[] = { 0xD2, 0x10, 0x00, 0x00, 0x01, 0x34 };
		if(irdeto_t0_cmd_get_resp(reader, sc_T0CFile, 0x9049, T0GET, 0x00, cta_res, &cta_lr, 6, false) == IRDETO_T0_IO_ERROR)
		{
			return ERROR;
		}

		/* D2 36 04 00 01 23 -> 90 0D (optional Set Register 4) */
		uint8_t sc_T0SetReg4[] = { 0xD2, 0x36, 0x04, 0x00, 0x01, 0x23 };
		t0rc = irdeto_t0_cmd_get_resp(reader, sc_T0SetReg4, 0x900D, T0GET, 0x00, cta_res, &cta_lr, 6, false);
		if(t0rc == IRDETO_T0_IO_ERROR)
		{
			return ERROR;
		}
		if(t0rc == IRDETO_T0_OK && cta_lr >= anspadd + 4 + 2)
		{
			rdr_log_dbg(reader, D_READER, "Rand4: %02X%02X%02X%02X",
					cta_res[anspadd], cta_res[1 + anspadd], cta_res[2 + anspadd], cta_res[3 + anspadd]);
		}

		/* D2 2A 00 00 01 29 -> 90 89 (optional Register 15) */
		uint8_t sc_T0ReadReg15[] = { 0xD2, 0x2A, 0x00, 0x00, 0x01, 0x29 };
		if(irdeto_t0_cmd_get_resp(reader, sc_T0ReadReg15, 0x9089, T0GET, 0x00, cta_res, &cta_lr, 6, false) == IRDETO_T0_IO_ERROR)
		{
			return ERROR;
		}
	}
	else
	{
		uint8_t sc_T14GetSCDetails[] = { 0x02, 0x1E, 0x00, 0x00, 0x00 };
		uint8_t sc_T14GetCountryCode[] = { 0x02, 0x02, 0x03, 0x00, 0x00 };
		uint8_t sc_T14GetASCIISerial[] = { 0x02, 0x00, 0x03, 0x00, 0x00 };
		uint8_t sc_T14GetHEXSerial[] = { 0x02, 0x01, 0x00, 0x00, 0x00 };
		uint8_t sc_T14GetCardFile[] = { 0x02, 0x0E, 0x02, 0x00, 0x00 };
		uint8_t sc_T14GetReg15[] = { 0x02, 0x15, 0x00, 0x00, 0x00 };

		cta_lr = 0;
		if(!irdeto_do_cmd(reader, sc_T14GetSCDetails, 0, cta_res, &cta_lr) && cta_lr >= 8)
		{
			rdr_log(reader, "Irdeto SC %0x version %0x revision %0x, patch level %0x",
					cta_res[0], cta_res[1], cta_res[2], cta_res[5]);
		}

		cta_lr = 0;
		if(irdeto_do_cmd(reader, sc_T14GetCountryCode, 0, cta_res, &cta_lr) || cta_lr != 18)
		{
			rdr_log(reader, "l2b T14 CountryCode read failed (lr=%u)", cta_lr);
			return ERROR;
		}
		csystem_data->acs = (cta_res[0] << 8) | cta_res[1];
		reader->caid = (cta_res[5] << 8) | cta_res[6];
		memcpy(csystem_data->country_code, cta_res + 13, 3);
		csystem_data->country_code[3] = 0;
		rdr_log(reader, "caid: %04X, acs: %x.%02x, country code: %s",
				reader->caid, csystem_data->acs >> 8, csystem_data->acs & 0xff,
				csystem_data->country_code);

		cta_lr = 0;
		if(irdeto_do_cmd(reader, sc_T14GetASCIISerial, 0, cta_res, &cta_lr) || cta_lr != 22)
		{
			rdr_log(reader, "l2b T14 ASCIISerial read failed (lr=%u)", cta_lr);
			return ERROR;
		}
		memcpy(ascii_serial, cta_res, 10);
		ascii_serial[10] = 0;

		cta_lr = 0;
		if(irdeto_do_cmd(reader, sc_T14GetHEXSerial, 0, cta_res, &cta_lr) || cta_lr != 18)
		{
			rdr_log(reader, "l2b T14 HEXSerial read failed (lr=%u)", cta_lr);
			return ERROR;
		}
		if(cta_res[10] > CS_MAXPROV)
		{
			rdr_log(reader, "l2b: invalid provider count %u (max %d)", cta_res[10], CS_MAXPROV);
			return ERROR;
		}
		reader->nprov = cta_res[10];
		memcpy(reader->hexserial, cta_res + 12, 4);
		rdr_log_sensitive(reader, "providers: %d, ascii serial: {%s}, hex serial: {%02X%02X%02X}, hex base: {%02X}",
				reader->nprov, ascii_serial, reader->hexserial[0], reader->hexserial[1], reader->hexserial[2], reader->hexserial[3]);

		for(sc_T14GetCardFile[2] = 2; sc_T14GetCardFile[2] < 4; sc_T14GetCardFile[2]++)
		{
			reader_chk_cmd(sc_T14GetCardFile, 0);
		}

		reader_chk_cmd(sc_T14GetReg15, 0);
	}

	if(irdeto_pairing_init(reader) != OK)
	{
		return ERROR;
	}

	/* RSA modulus: reader->rsa_mod (64 bytes from config rsakey) */
	uint8_t rsa_mod_buf[0x40];
	uint8_t rsa_exp7[6] = { 0, 0, 0, 0, 0, 7 };
	uint8_t challenge_64[0x40] = { 0 };
	uint8_t challenge_tail[24] = { 0 };
	uint8_t camkeydata[0x40] = { 0 };
	int32_t init_rc = ERROR;

	memcpy(rsa_mod_buf, reader->rsa_mod, 0x40);

	/* Build 64-byte challenge block */
	if(!irdeto_l2b_build_challenge_block(challenge_64, reader->l2b_signkey))
	{
		rdr_log(reader, "l2b: secure random generation failed for challenge block");
		goto l2b_cleanup;
	}

	/* Save pre-RSA challenge tail (bytes 0x28-0x3F) for key48 derivation */
	memcpy(challenge_tail, challenge_64 + 0x28, 24);

	/* Encrypt challenge: challenge = challenge^7 mod rsa_mod */
	if(!irdeto_l2b_rsa_mod_exp(challenge_64, 0x40, rsa_mod_buf, 0x40, rsa_exp7, sizeof(rsa_exp7)))
	{
		rdr_log(reader, "l2b: RSA challenge encryption failed");
		goto l2b_cleanup;
	}

	/* IPRCi probe */
	if(t0 == 1)
	{
		uint8_t sc_T0IPRCiProbe[] = { 0xD2, 0x50, 0x01, 0x00, 0x01, 0x15 };
		cta_lr = 0;
		int32_t probe_rc = reader_cmd2icc(reader, sc_T0IPRCiProbe, sizeof(sc_T0IPRCiProbe), cta_res, &cta_lr);
		if(probe_rc || cta_lr < 2 || cta_lr > CTA_RES_LEN)
		{
			rdr_log(reader, "IPRCi probe failed: rc=%d cta_lr=%u", probe_rc, cta_lr);
			goto l2b_cleanup;
		}
		uint16_t sw = (uint16_t)b2i(2, cta_res + cta_lr - 2);
		if((sw >> 8) != 0x90 && (sw >> 8) != 0x61)
		{
			rdr_log(reader, "IPRCi probe returned error SW=%04X", sw);
			goto l2b_cleanup;
		}
		int32_t anslength = cta_res[cta_lr - 1];
		if(anslength == 0 || anslength + 2 > CTA_RES_LEN)
		{
			rdr_log(reader, "IPRCi probe invalid response length %d (SW=%04X)", anslength, sw);
			goto l2b_cleanup;
		}
		sc_T0_Cmd[2] = 0x01;
		sc_T0_Cmd[4] = (uint8_t)anslength;
		cta_lr = 0;
		uint16_t probe_status = 0;
		int32_t grc = reader_cmd2icc(reader, sc_T0_Cmd, sizeof(sc_T0_Cmd), cta_res, &cta_lr);
		if(grc || !irdeto_t0_validate_frame(cta_res, cta_lr, (uint8_t)anslength, &probe_status))
		{
			rdr_log(reader, "IPRCi probe GET RESPONSE failed: grc=%d cta_lr=%u expected=%d", grc, cta_lr, anslength + 2);
			goto l2b_cleanup;
		}
		if(sw == 0x9009)
		{
			char probebuf[64];
			uint16_t dump_len = (cta_lr > 16) ? 16 : cta_lr;
			rdr_log(reader, "IPRCiLayer supported (status=%04X)", probe_status);
			rdr_log_dbg(reader, D_READER, "IPRCi probe resp=[%s]",
						cs_hexdump(1, cta_res, dump_len, probebuf, sizeof(probebuf)));
		}
		else
		{
			char probebuf[64];
			uint16_t dump_len = (cta_lr > 16) ? 16 : cta_lr;
			rdr_log(reader, "IPRCi probe returned SW=%04X status=%04X resp=[%s]",
					sw, probe_status, cs_hexdump(1, cta_res, dump_len, probebuf, sizeof(probebuf)));
		}
	}
	else
	{
		uint8_t sc_T14IPRCiProbe[] = { 0x02, 0x28, 0x01, 0x00, 0x00 };
		cta_lr = 0;
		int32_t probe_rc = reader_cmd2icc(reader, sc_T14IPRCiProbe, sizeof(sc_T14IPRCiProbe), cta_res, &cta_lr);
		if(probe_rc || cta_lr < 2 || cta_lr > CTA_RES_LEN)
		{
			rdr_log(reader, "IPRCi probe failed (T14): rc=%d cta_lr=%u", probe_rc, cta_lr);
			goto l2b_cleanup;
		}
		uint16_t sw = (uint16_t)b2i(2, cta_res + cta_lr - 2);
		if(sw == 0x0012)
		{
			rdr_log(reader, "IPRCiLayer supported");
		}
		else
		{
			rdr_log_dbg(reader, D_READER, "IPRCi probe (T14) returned SW=%04X", sw);
		}
	}

	/* Send encrypted challenge and get CamKeyData */
	bool iprci_ok = false;
	bool retry_flag = false;
	do
	{
		if(t0 == 1)
		{
			/* T0 path: D2 50 01 00 41 [64B challenge] [1B checksum]
			 * Checksum = 0x55 XOR all 64 challenge bytes, placed at cmd[0x45]
			 * Total command = 70 bytes (5 header + 64 data + 1 checksum)
			 * Expected SW = 0x9049 (73 bytes CamKeyData response)
			 */
			uint8_t sc_T0IPRCiCmd[70];
			memset(sc_T0IPRCiCmd, 0, sizeof(sc_T0IPRCiCmd));
			sc_T0IPRCiCmd[0] = 0xD2;
			sc_T0IPRCiCmd[1] = 0x50;
			sc_T0IPRCiCmd[2] = 0x01;
			sc_T0IPRCiCmd[3] = 0x00;
			sc_T0IPRCiCmd[4] = 0x41; /* Lc = 0x41 (64 data + 1 checksum) */
			memcpy(sc_T0IPRCiCmd + 5, challenge_64, 0x40);
			sc_T0IPRCiCmd[0x45] = irdeto_l2b_challenge_checksum(challenge_64, 0x55);

			cta_lr = 0;
			int32_t cmd_rc = reader_cmd2icc(reader, sc_T0IPRCiCmd, sizeof(sc_T0IPRCiCmd), cta_res, &cta_lr);
			bool init_valid = (!cmd_rc && cta_lr >= 2 && cta_lr <= CTA_RES_LEN);
			uint16_t sw = init_valid ? (uint16_t)b2i(2, cta_res + cta_lr - 2) : 0;
			if(init_valid && sw == 0x9049)
			{
				int32_t ans2 = cta_res[cta_lr - 1];
				if(ans2 == 0 || ans2 + 2 > CTA_RES_LEN)
				{
					goto l2b_cleanup;
				}
				sc_T0_Cmd[2] = 0x01;
				sc_T0_Cmd[4] = (uint8_t)ans2;
				cta_lr = 0;
				uint16_t chal_status = 0;
				int32_t grc = reader_cmd2icc(reader, sc_T0_Cmd, sizeof(sc_T0_Cmd), cta_res, &cta_lr);
				if(grc || !irdeto_t0_validate_frame(cta_res, cta_lr, (uint8_t)ans2, &chal_status))
				{
					rdr_log(reader, "IPRCi GET RESPONSE failed: grc=%d cta_lr=%u expected=%d", grc, cta_lr, ans2 + 2);
					goto l2b_cleanup;
				}
				if(chal_status == 0x0009)
				{
					init_rc = IRDETO_LAYER2A_REQUIRED;
					goto l2b_cleanup;
				}
				if(chal_status != 0x0000)
				{
					rdr_log(reader, "IPRCi challenge rejected: SW=%04X status=%04X", sw, chal_status);
					goto l2b_cleanup;
				}
				if(cta_lr < (uint16_t)(anspadd + 0x40 + 2))
				{
					rdr_log(reader, "IPRCi CamKeyData response too short (%u bytes)", cta_lr);
					goto l2b_cleanup;
				}
				rdr_log(reader, "IPRCi CamKeyData received OK");
				iprci_ok = true;
			}
			else
			{
				uint16_t orig_lr = cta_lr;
				bool logged_body = false;
				/* Drain and log pending T0 response (e.g. 90 09 error body) */
				if(init_valid && ((sw >> 8) == 0x90 || (sw >> 8) == 0x61))
				{
					int32_t err_len = cta_res[orig_lr - 1];
					if(err_len > 0 && err_len + 2 <= CTA_RES_LEN)
					{
						sc_T0_Cmd[2] = 0x01;
						sc_T0_Cmd[4] = (uint8_t)err_len;
						cta_lr = 0;
						uint16_t err_status = 0;
						int32_t err_grc = reader_cmd2icc(reader, sc_T0_Cmd, sizeof(sc_T0_Cmd), cta_res, &cta_lr);
						if(!err_grc && irdeto_t0_validate_frame(cta_res, cta_lr, (uint8_t)err_len, &err_status))
						{
							char errbuf[64];
							uint16_t dump_len = (cta_lr > 16) ? 16 : cta_lr;
							rdr_log(reader, "IPRCi challenge failed: SW=%04X status=%04X resp=[%s]",
									sw, err_status,
									cs_hexdump(1, cta_res, dump_len, errbuf, sizeof(errbuf)));
							if(err_status == 0x0009)
							{
								init_rc = IRDETO_LAYER2A_REQUIRED;
								goto l2b_cleanup;
							}
							logged_body = true;
						}
						else
						{
							rdr_log(reader, "IPRCi challenge error drain failed: SW=%04X grc=%d cta_lr=%u expected=%d",
									sw, err_grc, cta_lr, err_len + 2);
							logged_body = true;
						}
					}
				}
				if(!logged_body)
				{
					if(init_valid)
					{
						rdr_log(reader, "IPRCi challenge failed: cta_lr=%u SW=%04X", orig_lr, sw);
					}
					else
					{
						rdr_log(reader, "IPRCi challenge failed: cmd_rc=%d cta_lr=%u", cmd_rc, orig_lr);
					}
				}
				if(retry_flag)
				{
					rdr_log(reader, "IPRCi challenge failed twice, giving up");
					goto l2b_cleanup;
				}
				retry_flag = true;
				cs_sleepms(1000);
			}
		}
		else
		{
			uint8_t sc_T14IPRCiCmd[69];
			memset(sc_T14IPRCiCmd, 0, sizeof(sc_T14IPRCiCmd));
			sc_T14IPRCiCmd[0] = 0x02;
			sc_T14IPRCiCmd[1] = 0x28;
			sc_T14IPRCiCmd[2] = 0x01;
			sc_T14IPRCiCmd[3] = 0x00;
			sc_T14IPRCiCmd[4] = 0x40;
			memcpy(sc_T14IPRCiCmd + 5, challenge_64, 0x40);

			cta_lr = 0;
			int32_t cmd_rc = reader_cmd2icc(reader, sc_T14IPRCiCmd, sizeof(sc_T14IPRCiCmd), cta_res, &cta_lr);
			bool init_valid = (!cmd_rc && cta_lr >= 2 && cta_lr <= CTA_RES_LEN);
			uint16_t sw = init_valid ? (uint16_t)b2i(2, cta_res + cta_lr - 2) : 0;
			if(init_valid && sw == 0x0000)
			{
				if(cta_lr < (uint16_t)(anspadd + 0x40 + 2))
				{
					rdr_log(reader, "IPRCi CamKeyData response too short (T14: %u bytes)", cta_lr);
					goto l2b_cleanup;
				}
				iprci_ok = true;
			}
			else
			{
				if(init_valid)
				{
					rdr_log(reader, "IPRCi challenge failed (T14): cta_lr=%u SW=%04X", cta_lr, sw);
				}
				else
				{
					rdr_log(reader, "IPRCi challenge failed (T14): cmd_rc=%d cta_lr=%u", cmd_rc, cta_lr);
				}
				if(retry_flag)
				{
					rdr_log(reader, "IPRCi challenge failed twice (T14), giving up");
					goto l2b_cleanup;
				}
				retry_flag = true;
				cs_sleepms(1000);
			}
		}
	}
	while(!iprci_ok);

	/* Decrypt CamKeyData and extract CamKey */
	memcpy(camkeydata, cta_res + anspadd, 0x40);

	/* Decrypt: camkeydata = camkeydata^7 mod rsa_mod (64B modulus) */
	if(!irdeto_l2b_rsa_mod_exp(camkeydata, 0x40, rsa_mod_buf, 0x40, rsa_exp7, sizeof(rsa_exp7)))
	{
		rdr_log(reader, "l2b: RSA CamKeyData decryption failed");
		goto l2b_cleanup;
	}

	/* Verify PKCS#1 type 2 and card response flag on raw RSA output */
	if(camkeydata[0] != 0x00 || camkeydata[1] != 0x02 || camkeydata[0x17] != 0x01)
	{
		rdr_log(reader, "l2b: cmd28 decrypted error (hdr=%02X%02X flag=%02X)",
				camkeydata[0], camkeydata[1], camkeydata[0x17]);
		goto l2b_cleanup;
	}

	/* Check signkey at offset 0x18 on raw RSA output */
	if(memcmp(camkeydata + 0x18, reader->l2b_signkey, 0x10) != 0)
	{
		rdr_log(reader, "l2b: cmd28 signkey mismatch (check rsakey and l2b_signkey)");
		goto l2b_cleanup;
	}

	if(reader->l2b_deskey_length != sizeof(reader->l2b_deskey) ||
	   !array_has_nonzero_byte(reader->l2b_deskey, sizeof(reader->l2b_deskey)))
	{
		rdr_log(reader, "l2b: l2b_deskey must be a non-zero 8-byte key (16 hex chars) in config");
		goto l2b_cleanup;
	}

	rdr_log_dbg(reader, D_READER, "l2b: PKCS#1 framing and signkey verified");
	irdeto_l2b_derive_camkey(csystem_data->camkey, challenge_tail, camkeydata + 0x28, reader->l2b_deskey);
	init_rc = OK;

l2b_cleanup:
	l2b_zero_mem(rsa_mod_buf, sizeof(rsa_mod_buf));
	l2b_zero_mem(challenge_64, sizeof(challenge_64));
	l2b_zero_mem(challenge_tail, sizeof(challenge_tail));
	l2b_zero_mem(camkeydata, sizeof(camkeydata));
	if(init_rc == IRDETO_LAYER2A_REQUIRED)
	{
		return IRDETO_LAYER2A_REQUIRED;
	}
	if(init_rc != OK)
	{
		return ERROR;
	}
	return irdeto_card_init_provider(reader);
}

/*
 * Legacy T0 layer2a exchange used after an L2B response status of 0x0009.
 *
 * Differences from L2B:
 *   - APDU P1 is 0x00 rather than 0x01 (D2 50 00 00 41 ...)
 *   - checksum seed is 0x54 rather than 0x55
 *   - CamKey is the 8-byte XOR of the saved challenge tail (offset 0x28)
 *     and decrypted response tail (offset 0x28 in our right-aligned RSA output)
 */
static int32_t irdeto_card_init_l2a(struct s_reader *reader)
{
	struct irdeto_data *csystem_data = reader->csystem_data;
	uint8_t rsa_mod_buf[0x40] = { 0 };
	uint8_t rsa_exp7[6] = { 0, 0, 0, 0, 0, 7 };
	uint8_t challenge[0x40] = { 0 };
	uint8_t challenge_tail[8] = { 0 };
	uint8_t response[0x40] = { 0 };
	uint8_t command[70] = { 0 };
	uint8_t get_resp[] = { T0GET, 0xFE, 0x00, 0x00, 0x00 };
	def_resp;
	cta_lr = 0;
	uint16_t status = 0;
	int32_t init_rc = ERROR;

	if(!csystem_data || !csystem_data->t0)
	{
		return ERROR;
	}
	if(reader->l2b_signkey_length != 0x10 || !array_has_nonzero_byte(reader->l2b_signkey, 0x10) ||
	   reader->rsa_mod_length != 0x40 || !array_has_nonzero_byte(reader->rsa_mod, 0x40) ||
	   reader->rsa_mod[0] == 0 || (reader->rsa_mod[0x3F] & 1) == 0)
	{
		rdr_log(reader, "layer2a requires the configured 16-byte l2b_signkey and valid odd 64-byte rsakey");
		return ERROR;
	}

	memcpy(rsa_mod_buf, reader->rsa_mod, sizeof(rsa_mod_buf));
	if(!irdeto_l2b_build_challenge_block(challenge, reader->l2b_signkey))
	{
		rdr_log(reader, "layer2a: secure random generation failed for challenge block");
		goto layer2a_cleanup;
	}
	memcpy(challenge_tail, challenge + 0x28, sizeof(challenge_tail));
	if(!irdeto_l2b_rsa_mod_exp(challenge, sizeof(challenge), rsa_mod_buf, sizeof(rsa_mod_buf),
							   rsa_exp7, sizeof(rsa_exp7)))
	{
		rdr_log(reader, "layer2a: RSA challenge encryption failed");
		goto layer2a_cleanup;
	}

	command[0] = 0xD2;
	command[1] = 0x50;
	command[2] = 0x00; /* L2A, unlike L2B's 0x01 */
	command[3] = 0x00;
	command[4] = 0x41;
	memcpy(command + 5, challenge, sizeof(challenge));
	command[0x45] = irdeto_l2b_challenge_checksum(challenge, 0x54);

	int32_t cmd_rc = reader_cmd2icc(reader, command, sizeof(command), cta_res, &cta_lr);
	bool init_valid = (!cmd_rc && cta_lr >= 2 && cta_lr <= CTA_RES_LEN);
	uint16_t sw = init_valid ? (uint16_t)b2i(2, cta_res + cta_lr - 2) : 0;
	if(!init_valid || sw != 0x9049)
	{
		uint16_t orig_lr = cta_lr;
		if(init_valid && ((sw >> 8) == 0x90 || (sw >> 8) == 0x61))
		{
			int32_t err_len = cta_res[orig_lr - 1];
			if(err_len > 0 && err_len + 2 <= CTA_RES_LEN)
			{
				get_resp[4] = (uint8_t)err_len;
				cta_lr = 0;
				uint16_t err_status = 0;
				if(!reader_cmd2icc(reader, get_resp, sizeof(get_resp), cta_res, &cta_lr) &&
				   irdeto_t0_validate_frame(cta_res, cta_lr, (uint8_t)err_len, &err_status))
				{
					rdr_log(reader, "layer2a challenge rejected (SW=%04X, status=%04X)", sw, err_status);
					if(err_status == 0x0009)
					{
						init_rc = IRDETO_CLASSIC_FALLBACK;
					}
					goto layer2a_cleanup;
				}
			}
		}
		rdr_log(reader, "layer2a challenge command failed (rc=%d, lr=%u, SW=%04X)", cmd_rc, orig_lr, sw);
		goto layer2a_cleanup;
	}

	int32_t answer_length = cta_res[cta_lr - 1];
	if(answer_length == 0 || answer_length + 2 > CTA_RES_LEN)
	{
		rdr_log(reader, "layer2a returned an invalid response length %d", answer_length);
		goto layer2a_cleanup;
	}
	get_resp[4] = (uint8_t)answer_length;
	cta_lr = 0;
	if(reader_cmd2icc(reader, get_resp, sizeof(get_resp), cta_res, &cta_lr) ||
	   !irdeto_t0_validate_frame(cta_res, cta_lr, (uint8_t)answer_length, &status))
	{
		rdr_log(reader, "layer2a GET RESPONSE failed (lr=%u)", cta_lr);
		goto layer2a_cleanup;
	}
	if(status == 0x0009)
	{
		rdr_log(reader, "layer2a challenge rejected (SW=%04X, status=%04X)", sw, status);
		init_rc = IRDETO_CLASSIC_FALLBACK;
		goto layer2a_cleanup;
	}
	if(status != 0x0000 || cta_lr < 0x40 + 8 + 2)
	{
		rdr_log(reader, "layer2a GET RESPONSE failed (lr=%u, status=%04X)", cta_lr, status);
		goto layer2a_cleanup;
	}

	/* T0 response carries an 8-byte transport prefix before the 64-byte RSA block. */
	memcpy(response, cta_res + 8, sizeof(response));
	if(!irdeto_l2b_rsa_mod_exp(response, sizeof(response), rsa_mod_buf, sizeof(rsa_mod_buf),
							   rsa_exp7, sizeof(rsa_exp7)))
	{
		rdr_log(reader, "layer2a: RSA response decryption failed");
		goto layer2a_cleanup;
	}

	/* irdeto_l2b_rsa_mod_exp() right-aligns BN_bn2bin() into 64 bytes, preserving
	 * the leading 0x00 of the PKCS#1 type-2 block (signkey at 0x18, tail at 0x28). */
	if(response[0] != 0x00 || response[1] != 0x02)
	{
		rdr_log(reader, "layer2a: decrypted response framing error (hdr=%02X%02X flag=%02X)",
				response[0], response[1], response[0x17]);
		goto layer2a_cleanup;
	}
	if(memcmp(response + 0x18, reader->l2b_signkey, 0x10) != 0)
	{
		rdr_log(reader, "layer2a: decrypted response signkey mismatch (check rsakey and l2b_signkey)");
		goto layer2a_cleanup;
	}

	for(int32_t i = 0; i < 8; i++)
	{
		csystem_data->camkey[i] = challenge_tail[i] ^ response[0x28 + i];
	}
	memset(csystem_data->iv, 0, sizeof(csystem_data->iv));
	csystem_data->l2b_active = true;
	rdr_log(reader, "calculated camkey for layer2a");
	init_rc = OK;

layer2a_cleanup:
	l2b_zero_mem(rsa_mod_buf, sizeof(rsa_mod_buf));
	l2b_zero_mem(challenge, sizeof(challenge));
	l2b_zero_mem(challenge_tail, sizeof(challenge_tail));
	l2b_zero_mem(response, sizeof(response));
	if(init_rc == IRDETO_CLASSIC_FALLBACK)
	{
		return IRDETO_CLASSIC_FALLBACK;
	}
	if(init_rc != OK)
	{
		return ERROR;
	}
	return irdeto_card_init_provider(reader);
}

static int32_t irdeto_card_init_classic(struct s_reader *reader, ATR *newatr)
{
	def_resp;
	get_atr;
	uint8_t buf[256] = { 0 };
	uint8_t sc_T14GetCamKey384DZ[] = {
		0x02, 0x09, 0x03, 0x00, 0x40,
		0x27, 0xF2, 0xD6, 0xCD, 0xE6, 0x88, 0x62, 0x46,
		0x81, 0xB0, 0xF5, 0x3E, 0x6F, 0x13, 0x4D, 0xCC,
		0xFE, 0xD0, 0x67, 0xB1, 0x93, 0xDD, 0xF4, 0xDE,
		0xEF, 0xF5, 0x3B, 0x04, 0x1D, 0xE5, 0xC3, 0xB2,
		0x54, 0x38, 0x57, 0x7E, 0xC8, 0x39, 0x07, 0x2E,
		0xD2, 0xF4, 0x05, 0xAA, 0x15, 0xB5, 0x55, 0x24,
		0x90, 0xBB, 0x9B, 0x00, 0x96, 0xF0, 0xCB, 0xF1,
		0x8A, 0x08, 0x7F, 0x0B, 0xB8, 0x79, 0xC3, 0x5D };
	uint8_t sc_T14GetCamKey383C[] = {
		0x02, 0x09, 0x03, 0x00, 0x40,
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF,
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

	uint8_t sc_T14GetCountryCode[] = { 0x02, 0x02, 0x03, 0x00, 0x00 };
	uint8_t sc_T14GetASCIISerial[] = { 0x02, 0x00, 0x03, 0x00, 0x00 };
	uint8_t sc_T14GetHEXSerial[] = { 0x02, 0x01, 0x00, 0x00, 0x00 };
	uint8_t sc_T14GetSCDetails[] = { 0x02, 0x1E, 0x00, 0x00, 0x00 };
	uint8_t sc_T14GetCardFile[] = { 0x02, 0x0E, 0x02, 0x00, 0x00 };

	uint8_t sc_T0CamKey[70] = { 0xD2, 0x12, 0x00, 0x00, 0x41 };
	uint8_t sc_T0Country[] = { 0xD2, 0x04, 0x00, 0x00, 0x01, 0x3E };
	uint8_t sc_T0Ascii[] = { 0xD2, 0x00, 0x03, 0x00, 0x01, 0x3F };
	uint8_t sc_T0Hex[] = { 0xD2, 0x02, 0x03, 0x00, 0x01, 0x3E };
	uint8_t sc_T0SCDetails[] = { 0xD2, 0x3C, 0x00, 0x00, 0x01, 0x22 };
	uint8_t sc_T0CFile[] = { 0xD2, 0x1C, 0x02, 0x00, 0x01, 0x30 };
	uint8_t sc_T0_Cmd[] = { T0GET, 0xFE, 0x00, 0x00, 0x00 };

	int32_t anspadd = 0;
	int32_t t0 = 0;

	if(!memcmp(atr + 4, "IRDETO", 6))
	{
		t0 = 0;
	}
	else
	{
		if((!memcmp(atr + 5, "IRDETO", 6)) || (((atr[6] == 0xC4) && (atr[9] == 0x8F) && (atr[10] == 0xF1)) && reader->force_irdeto))
		{
			t0 = 1;
			anspadd = 8;
			rdr_log(reader, "Hist. Bytes: %.*s", atr_size > 5 ? (int)(atr_size - 5) : 0, atr + 5);
		}
		else
		{
			return ERROR;
		}
	}

	if(!cs_malloc(&reader->csystem_data, sizeof(struct irdeto_data)))
	{
		return ERROR;
	}
	struct irdeto_data *csystem_data = reader->csystem_data;
	csystem_data->t0 = t0;
	csystem_data->l2b_active = false;
	memset(csystem_data->iv, 0, 8);

	rdr_log(reader, "detect irdeto card");
	if(reader->l2b_signkey_length == 0 && (array_has_nonzero_byte(reader->rsa_mod, 64) > 0) && (!reader->force_irdeto || csystem_data->t0)) // we use rsa from config as camkey
	{
		char tmp_dbg[65];
		rdr_log_dbg(reader, D_READER, "using camkey data from config");
		rdr_log_dbg_sensitive(reader, D_READER, "     camkey: {%s}", cs_hexdump(0, reader->boxkey, sizeof(reader->boxkey), tmp_dbg, sizeof(tmp_dbg)));
		if(csystem_data->t0 == 1)
		{
			memcpy(&sc_T0CamKey[5], reader->rsa_mod, 0x40);
			rdr_log_dbg_sensitive(reader, D_READER, "camkey-data: {%s}", cs_hexdump(0, &sc_T0CamKey[5], 32, tmp_dbg, sizeof(tmp_dbg)));
			rdr_log_dbg_sensitive(reader, D_READER, "camkey-data: {%s}", cs_hexdump(0, &sc_T0CamKey[37], 32, tmp_dbg, sizeof(tmp_dbg)));
		}
		else
		{
			memcpy(&sc_T14GetCamKey383C[5], reader->rsa_mod, 0x40);
			rdr_log_dbg_sensitive(reader, D_READER, "camkey-data: {%s}", cs_hexdump(0, &sc_T14GetCamKey383C[5], 32, tmp_dbg, sizeof(tmp_dbg)));
			rdr_log_dbg_sensitive(reader, D_READER, "camkey-data: {%s}", cs_hexdump(0, &sc_T14GetCamKey383C[37], 32, tmp_dbg, sizeof(tmp_dbg)));
		}
		l2b_zero_mem(tmp_dbg, sizeof(tmp_dbg));
	}
	else
	{
		if(csystem_data->t0 == 1)
		{
			if(reader->l2b_signkey_length > 0)
			{
				rdr_log(reader, "WARNING: classic fallback does not reuse rsakey (configured as dynamic RSA modulus); unset l2b_signkey to use rsakey as static CamKeyData");
			}
			else
			{
				rdr_log(reader, "WARNING: T0 protocol card can require the CamKey from config");
			}
		}
		else
		{
			memcpy(reader->boxkey, "\x11\x22\x33\x44\x55\x66\x77\x88", 8);
		}
	}

	/*
	 * Get Irdeto Smartcard Details - version - patch level etc
	 */
	if(csystem_data->t0 == 1)
	{
		if(irdeto_t0_get_resp(reader, sc_T0SCDetails, sizeof(sc_T0SCDetails), T0GET, 0x00, 0x00,
							  cta_res, &cta_lr, (uint16_t)(anspadd + 6 + 2)) != OK)
		{
			return ERROR;
		}
		rdr_log(reader, "Irdeto SC %0x version %0x revision %0x, patch level %0x", cta_res[0 + anspadd], cta_res[1 + anspadd], cta_res[2 + anspadd], cta_res[5 + anspadd]);
	}
	else
	{
		if(!irdeto_do_cmd(reader, sc_T14GetSCDetails, 0, cta_res, &cta_lr) && cta_lr >= 8)
		{
			rdr_log(reader, "Irdeto SC %0x version %0x revision %0x, patch level %0x", cta_res[0 + anspadd], cta_res[1 + anspadd], cta_res[2 + anspadd], cta_res[5 + anspadd]);
		}
	}

	/*
	 * CountryCode
	 */
	if(csystem_data->t0 == 1)
	{
		if(irdeto_t0_get_resp(reader, sc_T0Country, sizeof(sc_T0Country), T0GET, 0x00, 0x00,
							  cta_res, &cta_lr, (uint16_t)(anspadd + 16 + 2)) != OK)
		{
			return ERROR;
		}
	}
	else
	{
		reader_chk_cmd(sc_T14GetCountryCode, 18);
	}
	csystem_data->acs = (cta_res[0 + anspadd] << 8) | cta_res[1 + anspadd];
	reader->caid = (cta_res[5 + anspadd] << 8) | cta_res[6 + anspadd];
	memcpy(csystem_data->country_code, cta_res + 13 + anspadd, 3);
	rdr_log(reader, "caid: %04X, acs: %x.%02x, country code: %c%c%c",
		reader->caid, cta_res[0 + anspadd], cta_res[1 + anspadd], cta_res[13 + anspadd], cta_res[14 + anspadd], cta_res[15 + anspadd]);

	/*
	 * Ascii/Hex-Serial
	 */
	if(csystem_data->t0 == 1)
	{
		if(irdeto_t0_get_resp(reader, sc_T0Ascii, sizeof(sc_T0Ascii), T0GET, 0x00, 0x00,
							  cta_res, &cta_lr, (uint16_t)(anspadd + 10 + 2)) != OK)
		{
			return ERROR;
		}
	}
	else
	{
		reader_chk_cmd(sc_T14GetASCIISerial, 22);
	}
	memcpy(buf, cta_res + anspadd, 10);
	buf[10] = 0;
	if(csystem_data->t0 == 1)
	{
		if(irdeto_t0_get_resp(reader, sc_T0Hex, sizeof(sc_T0Hex), T0GET, 0x00, 0x00,
							  cta_res, &cta_lr, (uint16_t)(anspadd + 16 + 2)) != OK)
		{
			return ERROR;
		}
	}
	else
	{
		reader_chk_cmd(sc_T14GetHEXSerial, 18);
	}
	if(cta_res[10 + anspadd] > CS_MAXPROV)
	{
		rdr_log(reader, "invalid provider count %u (max %d)", cta_res[10 + anspadd], CS_MAXPROV);
		return ERROR;
	}
	reader->nprov = cta_res[10 + anspadd];
	memcpy(reader->hexserial, cta_res + 12 + anspadd, 4);

	rdr_log_sensitive(reader, "providers: %d, ascii serial: {%s}, hex serial: {%02X%02X%02X}, hex base: {%02X}",
		reader->nprov, buf, reader->hexserial[0], reader->hexserial[1], reader->hexserial[2], reader->hexserial[3]);

	/*
	 * CardFile
	 */
	if(csystem_data->t0 == 1)
	{
		if(irdeto_t0_get_resp(reader, sc_T0CFile, sizeof(sc_T0CFile), T0GET, 0x00, 0x00,
							  cta_res, &cta_lr, 2) != OK)
		{
			return ERROR;
		}
		sc_T0CFile[2] = 0x03;
		sc_T0CFile[5]++;
		if(irdeto_t0_get_resp(reader, sc_T0CFile, sizeof(sc_T0CFile), T0GET, 0x03, 0x00,
							  cta_res, &cta_lr, 2) != OK)
		{
			return ERROR;
		}
	}
	else
	{
		for(sc_T14GetCardFile[2] = 2; sc_T14GetCardFile[2] < 4; sc_T14GetCardFile[2]++)
		{
			reader_chk_cmd(sc_T14GetCardFile, 0);
		}
	}

	if(irdeto_pairing_init(reader) != OK)
	{
		return ERROR;
	}

	/*
	 * CamKey
	 */
	if(csystem_data->t0 == 1)
	{
		int32_t i, crc = 61;
		crc ^= 0x01, crc ^= 0x02, crc ^= 0x09;
		crc ^= sc_T0CamKey[2], crc ^= sc_T0CamKey[3], crc ^= (sc_T0CamKey[4] + 1);

		for(i = 5; i < (int)sizeof(sc_T0CamKey) - 1; i++)
		{
			crc ^= sc_T0CamKey[i];
		}
		sc_T0CamKey[69] = crc;

		if(irdeto_do_cmd(reader, sc_T0CamKey, 0x9011, cta_res, &cta_lr))
		{
			rdr_log(reader, "You have a bad Cam Key set");
			return ERROR;
		}
		int32_t anslength = cta_res[cta_lr - 1];
		sc_T0_Cmd[4] = anslength;
		reader_chk_cmd(sc_T0_Cmd, anslength + 2);
	}
	// Dirty hack for Ziggo will be removed when optimum values are find on these T14 cards for v2 and triple
	// There are also other readers suffering from simmilar issue for those cards.
	else if(((reader->caid == 0x0604) || (reader->caid == 0x1722)) && (csystem_data->t0 == 0) && (reader->typ == R_SMART) && (reader->smart_type >= 2))
	{
		// Quick and dirty containment for the SmargoV2, Triple and Ziggo irdeto caid: 0604 using smartreader protocol
		// dirty hack ziggo nl card smartreader v2 and triple will be removed after findings optimum T14 values for v2 and triple
		// For some reason only 4 to 5 bytes are received, while 8 bytes are expected.
		int32_t rc;
		if(reader->caid == 0x1722)
		{
			rc = reader_cmd2icc(reader, sc_T14GetCamKey384DZ, sizeof(sc_T14GetCamKey384DZ), cta_res, &cta_lr);
		}
		else
		{
			rc = reader_cmd2icc(reader, sc_T14GetCamKey383C, sizeof(sc_T14GetCamKey383C), cta_res, &cta_lr);
		}
		rdr_log_dbg(reader, D_READER, "SmargoV2 camkey exchange containment: Ignoring returncode (%d), should have been 0.", rc);
		rdr_log_dbg(reader, D_READER, "In case cardinit NOK and/or no entitlements, retry by restarting oscam.");
	} // end dirty hack
	else
	{
		if(reader->caid == 0x1722)
		{
			reader_chk_cmd(sc_T14GetCamKey384DZ, 0);
		}
		else
		{
			reader_chk_cmd(sc_T14GetCamKey383C, 0);
		}
	}

	return irdeto_card_init_provider(reader);
}

static int32_t irdeto_card_init(struct s_reader *reader, ATR *newatr)
{
	if(reader->l2b_signkey_length > 0)
	{
		int32_t rc = irdeto_card_init_l2b(reader, newatr);
		if(rc == IRDETO_LAYER2A_REQUIRED)
		{
			rdr_log(reader, "trying to do layer2a");
			int32_t layer2a_rc = irdeto_card_init_l2a(reader);
			if(layer2a_rc == OK)
			{
				rdr_log(reader, "layer2a success activated");
				return OK;
			}
			if(reader->csystem_data)
			{
				l2b_zero_mem(reader->csystem_data, sizeof(struct irdeto_data));
				NULLFREE(reader->csystem_data);
			}
			if(layer2a_rc == IRDETO_CLASSIC_FALLBACK)
			{
				rdr_log(reader, "layer2a unsupported by card, falling back to classic init");
				return irdeto_card_init_classic(reader, newatr);
			}
			rdr_log(reader, "layer2a failed");
			return ERROR;
		}
		if(rc != OK)
		{
			if(reader->csystem_data)
			{
				l2b_zero_mem(reader->csystem_data, sizeof(struct irdeto_data));
				NULLFREE(reader->csystem_data);
			}
			return ERROR;
		}
		return OK;
	}
	return irdeto_card_init_classic(reader, newatr);
}

static int32_t irdeto_decode_ecm_error(struct s_reader *reader, struct s_ecm_answer *ea, uint8_t sw1, uint8_t sw2)
{
	switch(sw1)
	{
		case 0x26: // valid for V6 and V7 cards *26 rare case card gets locked if bad EMM being written
			snprintf(ea->msglog, MSGLOGSIZE, "%.19s cardstatus: LOCKED", reader->label);
			return 1;

		case 0x27: // valid for V6 and V7 cards Time sync EMMs
		case 0x35: // valid for V6 and V7 cards Time sync EMMs
			snprintf(ea->msglog, MSGLOGSIZE, "%.23s Time Sync Global EMM needed", reader->label);
			return 1;

		case 0x33: // valid for all cards *33 comes in 2 cases Either Card Requires to be init with Dynamic RSA AKA cmd28/A0 or Pairing Enabled
			snprintf(ea->msglog, MSGLOGSIZE, "%.26s dynamic RSA init or pairing enabled", reader->label);
			return 1;

		case 0x90: // valid for all cards
			snprintf(ea->msglog, MSGLOGSIZE, "%.26s unsubscribed channel or chid missing", reader->label);
			return 1;

		case 0x92: // valid for all cards
			snprintf(ea->msglog, MSGLOGSIZE, "%.22s regional chid missing", reader->label);
			return 1;

		case 0x9C: // valid for all cards
			snprintf(ea->msglog, MSGLOGSIZE, "%.16s masterkey error", reader->label);
			return 1;

		case 0x9E: // valid for all cards *9E comes in 2 cases if card not fully updated OR if pairing Enabled
			if(sw2 == 0x65)
			{
				snprintf(ea->msglog, MSGLOGSIZE, "%.24s chipset pairing enabled", reader->label);
			}
			else
			{
				snprintf(ea->msglog, MSGLOGSIZE, "%.11s needs EMMs", reader->label);
			}
			return 1;

		case 0x9F: // valid for all cards
			snprintf(ea->msglog, MSGLOGSIZE, "%.12s missing key", reader->label);
			return 1;

		case 0xA0: // valid for all cards
			snprintf(ea->msglog, MSGLOGSIZE, "%.17s surflock enabled", reader->label);
			return 1;

		default:
			return 0;
	}
}

/* ============================================================ */
/* l2b do_ecm - ECM with IPRCi dynamic CamKey                   */
/* ============================================================ */
static int32_t irdeto_do_ecm_l2b(struct s_reader *reader, const ECM_REQUEST *er, struct s_ecm_answer *ea)
{
	def_resp;
	cta_lr = 0;
	uint8_t sc_T0Ecm[] = { 0xD5, 0x00, 0x80, 0x02, 0x00 };
	uint8_t sc_T0_Cmd[] = { T0ECM, 0xFE, 0x80, 0x02, 0x00 };
	uint8_t cta_cmd[MAX_ECM_SIZE];
	struct irdeto_data *csystem_data = reader->csystem_data;

	if(er->ecmlen < 7 || (er->ecm[1] & 0x0F) != 0 || er->ecm[2] < 4 ||
	   er->ecm[2] + 3 > er->ecmlen ||
	   er->ecm[2] + 3 > (int32_t)sizeof(cta_cmd))
	{
		rdr_log_dbg(reader, D_READER, "l2b: invalid ECM length (ecmlen=%d, sct_len=%u)",
					er->ecmlen, er->ecmlen >= 3 ? SCT_LEN(er->ecm) : 0);
		return ERROR;
	}

	int32_t i = 0, anspadd = 0;
	if(csystem_data->t0 == 1)
	{
		int32_t crc = 63;
		int32_t payload_len = er->ecm[2] - 3;
		anspadd = 8;
		sc_T0Ecm[4] = er->ecm[2] - 2;
		crc ^= 0x01;
		crc ^= 0x05;
		crc ^= sc_T0Ecm[2];
		crc ^= sc_T0Ecm[3];
		crc ^= (sc_T0Ecm[4] - 1);
		for(i = 6; i < er->ecm[2] + 3; i++)
		{
			crc ^= er->ecm[i];
		}
		memcpy(cta_cmd, sc_T0Ecm, sizeof(sc_T0Ecm));
		memcpy(cta_cmd + 5, er->ecm + 6, payload_len);
		cta_cmd[5 + payload_len] = crc;

		cta_lr = 0;
		int32_t cmd_rc = reader_cmd2icc(reader, cta_cmd, cta_cmd[4] + 5, cta_res, &cta_lr);
		if(cmd_rc || cta_lr < 2)
		{
			return ERROR;
		}
		if(cta_res[cta_lr - 2] != 0x90 && cta_res[cta_lr - 2] != 0x61)
		{
			rdr_log(reader, "l2b ECM T0 error SW=%02X%02X", cta_res[cta_lr - 2], cta_res[cta_lr - 1]);
			return ERROR;
		}
		int32_t anslength = cta_res[cta_lr - 1];
		if(anslength == 0 || anslength + 2 > CTA_RES_LEN)
		{
			return ERROR;
		}
		sc_T0_Cmd[4] = (uint8_t)anslength;
		int32_t try = 1;
		int32_t ret;
		do
		{
			if(try > 1)
			{
				snprintf(ea->msglog, MSGLOGSIZE, "%.22s reader_chk_cmd try nr %i", reader->label, try);
			}
			reader_chk_cmd(sc_T0_Cmd, anslength + 2);
			if(cta_lr >= 4 && (cta_res[2] == 0x9D) && (cta_res[3] == 0x00))
			{
				ret = 0;
			}
			else
			{
				ret = 1;
			}
			ret = ret || (cta_lr <= 11);
			if(ret)
			{
				if(cta_lr >= 4)
				{
					if(irdeto_decode_ecm_error(reader, ea, cta_res[2], cta_res[3]))
					{
						return ERROR;
					}
					snprintf(ea->msglog, MSGLOGSIZE, "%.16s reader_chk_cmd [%u] %02x %02x", reader->label, cta_lr, cta_res[2], cta_res[3]);
					rdr_log(reader, "l2b ECM cmd error: %02x %02x", cta_res[2], cta_res[3]);
				}
				else
				{
					rdr_log(reader, "l2b ECM cmd error: short response (%u bytes)", cta_lr);
				}
			}
			try++;
		}
		while((try < 3) && (ret));
		if(ret)
		{
			return ERROR;
		}
	}
	else
	{
		static const uint8_t sc_T14EcmCmd[] = { 0x05, 0x00, 0x80, 0x02, 0x00 };
		memcpy(cta_cmd, sc_T14EcmCmd, sizeof(sc_T14EcmCmd));
		cta_cmd[4] = er->ecm[2] - 3;
		memcpy(cta_cmd + sizeof(sc_T14EcmCmd), &er->ecm[6], cta_cmd[4]);
		int32_t try = 1;
		int32_t ret;
		do
		{
			if(try > 1)
			{
				snprintf(ea->msglog, MSGLOGSIZE, "%.22s irdeto_do_cmd try nr %i", reader->label, try);
			}
			cta_lr = 0;
			ret = (irdeto_do_cmd(reader, cta_cmd, 0x9D00, cta_res, &cta_lr));
			ret = ret || (cta_lr <= 2);
			if(ret)
			{
				if(cta_lr >= 2)
				{
					if(irdeto_decode_ecm_error(reader, ea, cta_res[cta_lr - 2], cta_res[cta_lr - 1]))
					{
						return ERROR;
					}
					snprintf(ea->msglog, MSGLOGSIZE, "%.16s irdeto_do_cmd [%u] %02x %02x", reader->label, cta_lr, cta_res[cta_lr - 2], cta_res[cta_lr - 1]);
					rdr_log(reader, "l2b ECM cmd error (T14): %02x %02x", cta_res[cta_lr - 2], cta_res[cta_lr - 1]);
				}
				else
				{
					rdr_log(reader, "l2b ECM cmd error (T14): short response (%u bytes)", cta_lr);
				}
			}
			try++;
		}
		while((try < 3) && (ret));
		if(ret)
		{
			return ERROR;
		}
	}

	int32_t dec_len;
	if(csystem_data->t0 == 1)
	{
		dec_len = cta_res[7];
	}
	else
	{
		dec_len = cta_lr - 2;
	}

	if(dec_len < 24 || anspadd + dec_len + 2 > (int32_t)cta_lr || anspadd + dec_len + 2 > CTA_RES_LEN)
	{
		rdr_log(reader, "l2b ECM response invalid length (dec_len=%d, cta_lr=%u)", dec_len, cta_lr);
		return ERROR;
	}
	if(dec_len & 7)
	{
		rdr_log(reader, "l2b ECM response length not a multiple of 8 (dec_len=%d, cta_lr=%u)", dec_len, cta_lr);
		return ERROR;
	}

	irdeto_l2b_des_cbc_decrypt(csystem_data->camkey, csystem_data->iv,
							   cta_res + anspadd, dec_len);

	irdeto_log_cw_tweaking(csystem_data, ea, cta_res[5 + anspadd]);
	if(irdeto_cwpk_decrypt(reader, cta_res[5 + anspadd], cta_res + 8 + anspadd) != OK)
	{
		return ERROR;
	}
	memcpy(ea->cw, cta_res + 8 + anspadd, 16);

	if(!cfg.disablecrccws && !reader->disablecrccws &&
	   !chk_if_ignore_checksum((ECM_REQUEST *)er, &cfg.disablecrccws_only_for) &&
	   !chk_if_ignore_checksum((ECM_REQUEST *)er, &reader->disablecrccws_only_for) &&
	   !irdeto_l2b_cw_xcrc(ea->cw))
	{
		snprintf(ea->msglog, MSGLOGSIZE, "%.22s l2b cw crc error", reader->label);
		rdr_log(reader, "cw crc error (invalid key or IV desync - card reset may be required)");
		return ERROR;
	}
	return OK;
}

static int32_t irdeto_do_ecm_classic(struct s_reader *reader, const ECM_REQUEST *er, struct s_ecm_answer *ea)
{
	struct irdeto_data *csystem_data = reader->csystem_data;
	def_resp;
	cta_lr = 0; // suppress compiler error
	static const uint8_t sc_T14EcmCmd[] = { 0x05, 0x00, 0x00, 0x02, 0x00 };
	uint8_t sc_T0Ecm[] = { 0xD5, 0x00, 0x00, 0x02, 0x00 };
	uint8_t sc_T0_Cmd[] = { T0ECM, 0xFE, 0x00, 0x00, 0x00 };
	uint8_t cta_cmd[MAX_ECM_SIZE];

	if(er->ecmlen < 7 || er->ecm[2] < 4 || er->ecm[2] + 3 > er->ecmlen)
	{
		return ERROR;
	}
	int32_t i = 0, anspadd = 0;
	if(csystem_data->t0 == 1)
	{
		int32_t crc = 63;
		int32_t payload_len = er->ecm[2] - 3;
		anspadd = 8;
		sc_T0Ecm[4] = er->ecm[2] - 2;
		crc ^= 0x01;
		crc ^= 0x05;
		crc ^= sc_T0Ecm[2];
		crc ^= sc_T0Ecm[3];
		crc ^= (sc_T0Ecm[4] - 1);

		for(i = 6; i < er->ecm[2] + 3; i++)
		{
			crc ^= er->ecm[i];
		}

		memcpy(cta_cmd, sc_T0Ecm, sizeof(sc_T0Ecm));
		memcpy(cta_cmd + 5, er->ecm + 6, payload_len);
		cta_cmd[5 + payload_len] = crc;

		if(reader_cmd2icc(reader, cta_cmd, cta_cmd[4] + 5, cta_res, &cta_lr) || cta_lr < 2 || cta_lr > CTA_RES_LEN)
		{
			return ERROR;
		}
		if(cta_res[cta_lr - 2] != 0x90 && cta_res[cta_lr - 2] != 0x61)
		{
			return ERROR;
		}
		int32_t anslength = cta_res[cta_lr - 1];
		if(anslength == 0 || anslength + 2 > CTA_RES_LEN)
		{
			return ERROR;
		}

		sc_T0_Cmd[4] = anslength;

		int32_t try = 1;
		int32_t ret;
		do
		{
			if(try > 1)
			{
				snprintf(ea->msglog, MSGLOGSIZE, "%.22s reader_chk_cmd try nr %i", reader->label, try);
			}

			reader_chk_cmd(sc_T0_Cmd, anslength + 2);
			if(cta_lr >= 4 && (cta_res[2] == 0x9D) && (cta_res[3] == 0x00))
			{
				ret = 0;
			}
			else
			{
				ret = 1;
			}
			ret = ret || (cta_lr <= 11);
			if(ret)
			{
				if(cta_lr < 4 || irdeto_decode_ecm_error(reader, ea, cta_res[2], cta_res[3]))
				{
					return ERROR;
				}
				snprintf(ea->msglog, MSGLOGSIZE, "%.16s reader_chk_cmd [%d] %02x %02x", reader->label, cta_lr, cta_res[2], cta_res[3]);
			}
			try++;
		}
		while((try < 3) && (ret));

		if(ret)
		{
			return ERROR;
		}
	}
	else
	{
		memcpy(cta_cmd, sc_T14EcmCmd, sizeof(sc_T14EcmCmd));
		cta_cmd[4] = (er->ecm[2]) - 3;
		memcpy(cta_cmd + sizeof(sc_T14EcmCmd), &er->ecm[6], cta_cmd[4]);

		int32_t try = 1;
		int32_t ret;
		do
		{
			if(try > 1)
			{
				snprintf(ea->msglog, MSGLOGSIZE, "%.22s irdeto_do_cmd try nr %i", reader->label, try);
			}

			ret = (irdeto_do_cmd(reader, cta_cmd, 0x9D00, cta_res, &cta_lr));
			ret = ret || (cta_lr == 2);
			if(ret)
			{
				if(cta_lr < 2 || irdeto_decode_ecm_error(reader, ea, cta_res[cta_lr - 2], cta_res[cta_lr - 1]))
				{
					return ERROR;
				}
				snprintf(ea->msglog, MSGLOGSIZE, "%.16s irdeto_do_cmd [%d] %02x %02x", reader->label, cta_lr, cta_res[cta_lr - 2], cta_res[cta_lr - 1]);
			}
			try++;
		}
		while((try < 3) && (ret));

		if(ret)
		{
			return ERROR;
		}
	}

	if(cta_lr < anspadd + 22 + 2 || cta_lr > CTA_RES_LEN)
	{
		rdr_log(reader, "Irdeto ECM response too short for control words (%u bytes)", cta_lr);
		return ERROR;
	}

	irdeto_log_cw_tweaking(csystem_data, ea, cta_res[3 + anspadd]);

	ReverseSessionKeyCrypt(reader->boxkey, cta_res + 6 + anspadd);
	ReverseSessionKeyCrypt(reader->boxkey, cta_res + 14 + anspadd);
	if(irdeto_cwpk_decrypt(reader, cta_res[3 + anspadd], cta_res + 6 + anspadd) != OK)
	{
		return ERROR;
	}
	memcpy(ea->cw, cta_res + 6 + anspadd, 16);
	return OK;
}

int32_t irdeto_do_ecm(struct s_reader *reader, const ECM_REQUEST *er, struct s_ecm_answer *ea)
{
	const struct irdeto_data *csystem_data = reader->csystem_data;
	if(!csystem_data)
	{
		return ERROR;
	}
	return csystem_data->l2b_active
		? irdeto_do_ecm_l2b(reader, er, ea)
		: irdeto_do_ecm_classic(reader, er, ea);
}

static int32_t irdeto_get_emm_type(EMM_PACKET *ep, struct s_reader *rdr)
{
	int32_t i, l = (ep->emm[3] & 0x07);
	int32_t base = (ep->emm[3] >> 3);
	char dumprdrserial[l * 3], dumpemmserial[l * 3];

	rdr_log_dbg(rdr, D_EMM, "Entered irdeto_get_emm_type ep->emm[3]=%02x", ep->emm[3]);

	switch(l)
	{
		case 0:
			// global emm, 0 bytes addressed
			ep->type = GLOBAL;
			rdr_log_dbg(rdr, D_EMM, "GLOBAL base = %02x", base);

			if(base & 0x10) // hex serial based?
			{
				if(base == rdr->hexserial[3]) // does base match?
				{
					return 1;
				}
				else
				{
					return 0; // base doesnt match!
				}
			}
			else
			{
				return 1;
			} // provider based, match all!

		case 2:
			// shared emm, 2 bytes addressed
			ep->type = SHARED;
			memset(ep->hexserial, 0, 8);
			memcpy(ep->hexserial, ep->emm + 4, l);
#ifdef WITH_DEBUG
			if(cs_dblevel & D_EMM)
			{
				cs_hexdump(1, rdr->hexserial, l, dumprdrserial, sizeof(dumprdrserial));
				cs_hexdump(1, ep->hexserial, l, dumpemmserial, sizeof(dumpemmserial));
			}
#endif
			rdr_log_dbg_sensitive(rdr, D_EMM, "SHARED l = %d ep = {%s} rdr = {%s} base = %02x",
					l, dumpemmserial, dumprdrserial, base);

			if(base & 0x10)
			{
				// hex addressed
				return ((base == rdr->hexserial[3]) && (!memcmp(ep->emm + 4, rdr->hexserial, l)));
			}
			else
			{
				if(!memcmp(ep->emm + 4, rdr->hexserial, l))
				{
					return 1;
				}

				// provider addressed
				for(i = 0; i < rdr->nprov; i++)
				{
					if((base == rdr->prid[i][0]) && (!memcmp(ep->emm + 4, &rdr->prid[i][1], l)))
					{
						return 1;
					}
				}
			}
			rdr_log_dbg(rdr, D_EMM, "neither hex nor provider addressed or unknown provider id");
			return 0;

		case 3:
			// unique emm, 3 bytes addressed
			ep->type = UNIQUE;
			memset(ep->hexserial, 0, 8);
			memcpy(ep->hexserial, ep->emm + 4, l);

#ifdef WITH_DEBUG
			if(cs_dblevel & D_EMM)
			{
				cs_hexdump(1, rdr->hexserial, l, dumprdrserial, sizeof(dumprdrserial));
				cs_hexdump(1, ep->hexserial, l, dumpemmserial, sizeof(dumpemmserial));
				rdr_log_dbg_sensitive(rdr, D_EMM, "UNIQUE l = %d ep = {%s} rdr = {%s} base = %02x",
					l, dumpemmserial, dumprdrserial, base);
			}
#endif
			if(base & 0x10) // unique hex addressed
			{
				return ((base == rdr->hexserial[3]) && (!memcmp(ep->emm + 4, rdr->hexserial, l)));
			}
			else
			{
				if(!memcmp(ep->emm + 4, rdr->hexserial, l))
				{
					return 1;
				}

				// unique provider addressed
				for(i = 0; i < rdr->nprov; i++)
				{
					if((base == rdr->prid[i][0]) && (!memcmp(ep->emm + 4, &rdr->prid[i][1], l)))
					{
						return 1;
					}
				}
			}
			rdr_log_dbg(rdr, D_EMM, "neither hex nor provider addressed or unknown provider id");
			return 0;

		default:
			ep->type = UNKNOWN;
			rdr_log_dbg(rdr, D_EMM, "UNKNOWN");
			return 1;
	}
}

static int32_t irdeto_get_emm_filter(struct s_reader *rdr, struct s_csystem_emm_filter **emm_filters, unsigned int *filter_count)
{
	if(*emm_filters == NULL)
	{
		const unsigned int max_filter_count = 3 + (rdr->nprov * 2);
		if(!cs_malloc(emm_filters, max_filter_count * sizeof(struct s_csystem_emm_filter)))
		{
			return ERROR;
		}

		struct s_csystem_emm_filter *filters = *emm_filters;
		*filter_count = 0;

		unsigned int idx = 0;

		filters[idx].type = EMM_GLOBAL;
		filters[idx].enabled = 1;
		filters[idx].filter[0] = 0x82;
		filters[idx].mask[0] = 0xFF;
		filters[idx].filter[1] = rdr->hexserial[3] << 3;
		filters[idx].mask[1] = 0xFF;
		idx++;

		filters[idx].type = EMM_UNIQUE;
		filters[idx].enabled = 1;
		filters[idx].filter[0] = 0x82;
		filters[idx].mask[0] = 0xFF;
		filters[idx].filter[1] = 0xFB;
		filters[idx].mask[1] = 0x07;
		memcpy(&filters[idx].filter[2], rdr->hexserial, 3);
		memset(&filters[idx].mask[2], 0xFF, 3);
		idx++;

		// Shared on Hex Serial only for Betacrypt
		if(caid_is_betacrypt(rdr->caid))
		{
			filters[idx].type = EMM_SHARED;
			filters[idx].enabled = 1;
			filters[idx].filter[0] = 0x82;
			filters[idx].mask[0] = 0xFF;
			filters[idx].filter[1] = 0xFA;
			filters[idx].mask[1] = 0x07;
			memcpy(&filters[idx].filter[2], rdr->hexserial, 2);
			memset(&filters[idx].mask[2], 0xFF, 2);
			idx++;
		}

		int32_t i;
		for(i = 0; i < rdr->nprov; i++)
		{
			filters[idx].type = EMM_UNIQUE;
			filters[idx].enabled = 1;
			filters[idx].filter[0] = 0x82;
			filters[idx].mask[0] = 0xFF;
			filters[idx].filter[1] = 0xFB;
			filters[idx].mask[1] = 0x07;
			memcpy(&filters[idx].filter[2], &rdr->prid[i][1], 3);
			memset(&filters[idx].mask[2], 0xFF, 3);
			idx++;

			filters[idx].type = EMM_SHARED;
			filters[idx].enabled = 1;
			filters[idx].filter[0] = 0x82;
			filters[idx].mask[0] = 0xFF;
			filters[idx].filter[1] = 0xFA;
			filters[idx].mask[1] = 0x07;
			memcpy(&filters[idx].filter[2], &rdr->prid[i][1], 2);
			memset(&filters[idx].mask[2], 0xFF, 2);
			idx++;
		}

		*filter_count = idx;
	}

	return OK;
}

static int32_t irdeto_get_tunemm_filter(struct s_reader *rdr, struct s_csystem_emm_filter **emm_filters, unsigned int *filter_count)
{
	if(*emm_filters == NULL)
	{
		const unsigned int max_filter_count = 3;
		if(!cs_malloc(emm_filters, max_filter_count * sizeof(struct s_csystem_emm_filter)))
		{
			return ERROR;
		}

		struct s_csystem_emm_filter *filters = *emm_filters;
		*filter_count = 0;

		unsigned int idx = 0;

		filters[idx].type = EMM_GLOBAL;
		filters[idx].enabled = 1;
		filters[idx].filter[0] = 0x82;
		filters[idx].mask[0] = 0xFF;
		idx++;

		filters[idx].type = EMM_SHARED;
		filters[idx].enabled = 1;
		filters[idx].filter[0] = 0x83;
		filters[idx].filter[1] = rdr->hexserial[1];
		filters[idx].filter[2] = rdr->hexserial[0];
		filters[idx].filter[3] = 0x10;
		filters[idx].filter[4] = 0x00;
		filters[idx].filter[5] = 0x10;
		memset(&filters[idx].mask[0], 0xFF, 6);
		idx++;

		filters[idx].type = EMM_UNIQUE;
		filters[idx].enabled = 1;
		filters[idx].filter[0] = 0x83;
		filters[idx].filter[1] = rdr->hexserial[1];
		filters[idx].filter[2] = rdr->hexserial[0];
		filters[idx].filter[3] = 0x10;
		filters[idx].filter[4] = rdr->hexserial[2];
		filters[idx].filter[5] = 0x00;
		memset(&filters[idx].mask[0], 0xFF, 6);
		idx++;

		*filter_count = idx;
	}

	return OK;
}

void irdeto_add_emm_header(EMM_PACKET *ep)
{
	uint8_t bt_emm[MAX_EMM_SIZE];
	static const char *typtext[] = { "unknown", "unique", "shared", "global" };
	memset(bt_emm, 0, sizeof(bt_emm));

	ep->type = UNKNOWN;
	if((ep->emm[0] == 0x83) && (ep->emm[5] == 0x10))
	{
		if(ep->emm[7] == 0x00)
		{
			ep->type = UNIQUE;
		}
		else
		{
			ep->type = SHARED;
		}
	}
	else
	{
		if(ep->emm[0] == 0x82)
		{
			ep->type = GLOBAL;
		}
	}

	if((ep->type != UNKNOWN) && (ep->emmlen == 142))
	{
		cs_log_dbg(D_EMM, "[TUN_EMM] Type: %s - rewriting header", typtext[ep->type]);
	}
	else
	{
		return;
	}

	// BETACRYPT/IRDETO EMM HEADER:
	static uint8_t headerD0[6] = { 0x82, 0x70, 0x89, 0xd0, 0x01, 0x00 }; // GLOBAL
	static uint8_t headerD2[8] = { 0x82, 0x70, 0x8b, 0xd2, 0x00, 0x00, 0x01, 0x00 }; // SHARED
	static uint8_t headerD3[9] = { 0x82, 0x70, 0x8c, 0xd3, 0x00, 0x00, 0x00, 0x01, 0x00 }; // UNIQUE

	switch(ep->type)
	{
		case UNIQUE:
			memcpy(bt_emm, headerD3, sizeof(headerD3));
			memcpy(bt_emm + sizeof(headerD3), ep->emm + 8, ep->emmlen - 8);
			bt_emm[4] = ep->emm[4];
			bt_emm[5] = ep->emm[3];
			bt_emm[6] = ep->emm[6];
			ep->emmlen = 143;
			break;

		case SHARED:
			memcpy(bt_emm, headerD2, sizeof(headerD2));
			memcpy(bt_emm + sizeof(headerD2), ep->emm + 8, ep->emmlen - 8);
			bt_emm[4] = ep->emm[4];
			bt_emm[5] = ep->emm[3];
			ep->emmlen = 142;
			break;

		case GLOBAL:
			memcpy(bt_emm, headerD0, sizeof(headerD0));
			memcpy(bt_emm + sizeof(headerD0), ep->emm + 8, ep->emmlen - 8);
			ep->emmlen = 140;
			break;
	}
	memcpy(ep->emm, bt_emm, sizeof(bt_emm));
}

#define ADDRLEN 4 // Address length in EMM commands

static int32_t irdeto_do_emm(struct s_reader *reader, EMM_PACKET *ep)
{
	def_resp;
	static const uint8_t sc_T14EmmCmd[] = { 0x01, 0x00, 0x00, 0x00, 0x00 };
	static uint8_t sc_T0Emm[] = { 0xD1, 0x00, 0x00, 0x00, 0x00 };
	uint8_t sc_T0_Cmd[] = { T0EMM, 0xFE, 0x00, 0x00, 0x00 };
	struct irdeto_data *csystem_data = reader->csystem_data;
	uint8_t cta_cmd[272];

	if(ep->emm[0] != 0x82)
	{
		rdr_log_dbg(reader, D_EMM, "Invalid EMM: Has to start with 0x82, but starts with %02x!", ep->emm[0]);
		return ERROR;
	}

	int32_t i, l = (ep->emm[3] & 0x07), ok = 0;
	int32_t mode = (ep->emm[3] >> 3);
	uint8_t *emm = ep->emm;

	if(mode & 0x10)
	{
		// hex addressed
		ok = ((mode == reader->hexserial[3]) && ((!l) || (!memcmp(&emm[4], reader->hexserial, l))));
	}
	else
	{
		ok = !memcmp(&emm[4], reader->hexserial, l);

		// provider addressed
		for(i = 0; i < reader->nprov && !ok; i++)
		{
			ok = ((mode == reader->prid[i][0]) && ((!l) || (!memcmp(&emm[4], &reader->prid[i][1], l))));
		}
	}

	if(ok)
	{
		l++;
		if(l <= ADDRLEN)
		{
			if(csystem_data->t0 == 1)
			{
				int32_t dataLen = 0;

				if(ep->type == UNIQUE)
				{
					dataLen = ep->emm[2] - 1;
				}
				else
				{
					dataLen = ep->emm[2];
				}

				if((dataLen < 7) || (dataLen > ((int32_t)sizeof(ep->emm) - 6)) || (dataLen > ((int32_t)sizeof(cta_cmd) - 9)))
				{
					rdr_log_dbg(reader, D_EMM, "dataLen %d seems wrong, faulty EMM?", dataLen);
					return ERROR;
				}

				if(ep->type == GLOBAL)
				{
					dataLen += 2;
				}

				int32_t crc = 63;
				sc_T0Emm[4] = dataLen;
				memcpy(&cta_cmd, sc_T0Emm, sizeof(sc_T0Emm));
				crc ^= 0x01;
				crc ^= 0x01;
				crc ^= 0x00;
				crc ^= 0x00;
				crc ^= 0x00;
				crc ^= (dataLen - 1);
				memcpy(&cta_cmd[5], &ep->emm[3], 10);

				if(ep->type == UNIQUE)
				{
					memcpy(&cta_cmd[9], &ep->emm[9], dataLen - 4);
				}
				else
				{
					if(ep->type == GLOBAL)
					{
						memcpy(&cta_cmd[9], &ep->emm[6], 1);
						memcpy(&cta_cmd[10], &ep->emm[7], dataLen - 6);
						// cta_cmd[9]=0x00;
					}
					else
					{
						memcpy(&cta_cmd[9], &ep->emm[8], dataLen - 4);
					}
				}

				for(i = 5; i < dataLen + 4; i++)
				{
					crc ^= cta_cmd[i];
				}

				cta_cmd[dataLen - 1 + 5] = crc;
				cta_lr = 0;
				if(reader_cmd2icc(reader, cta_cmd, cta_cmd[4] + 5, cta_res, &cta_lr) || cta_lr < 2)
				{
					return ERROR;
				}
				if((cta_res[cta_lr - 2] & 0xF0) != 0x90 && cta_res[cta_lr - 2] != 0x61)
				{
					rdr_log_dbg(reader, D_EMM, "T0 EMM error SW=%02X%02X", cta_res[cta_lr - 2], cta_res[cta_lr - 1]);
					return ERROR;
				}
				int32_t anslength = cta_res[cta_lr - 1];
				if(anslength == 0 || anslength + 2 > CTA_RES_LEN)
				{
					return ERROR;
				}
				sc_T0_Cmd[4] = (uint8_t)anslength;
				reader_chk_cmd(sc_T0_Cmd, anslength + 2);

				if(csystem_data->l2b_active && cta_lr > 10)
				{
					int32_t emm_enc_len = cta_res[7];
					if(emm_enc_len >= 8 && (8 + emm_enc_len + 2) <= (int32_t)cta_lr && (8 + emm_enc_len + 2) <= CTA_RES_LEN)
					{
						irdeto_l2b_des_cbc_decrypt(csystem_data->camkey, csystem_data->iv,
												   cta_res + 8, emm_enc_len);
					}
				}

				rdr_log_dbg(reader, D_EMM,"response %02X %02X %02X %02X %02X (%s)",
					cta_res[0], cta_res[1], cta_res[2], cta_res[3], cta_res[4],
					(((cta_res[2] == 0) || (cta_res[2] == 0x7B) || (cta_res[2] == 0x7C)) ? "OK" : "ERROR"));

				if((cta_res[2] == 0x7B) || (cta_res[2] == 0x7C)) // chid already written or chid already up to date
				{
					return SKIPPED;
				}

				if(cta_res[2] == 0x00)
				{
					return OK;
				}
				return ERROR; // all other
			}
			else // T14 protocol based cards
			{
				const int32_t dataLen = SCT_LEN(emm) - 5 - l; // sizeof of emm bytes (nanos)

				if((dataLen < 1) || (dataLen > ((int32_t)sizeof(ep->emm) - 5 - l))
					|| (dataLen > ((int32_t)sizeof(cta_cmd) - (int32_t)sizeof(sc_T14EmmCmd) - ADDRLEN)))
				{
					rdr_log_dbg(reader, D_EMM, "dataLen %d seems wrong, faulty EMM?", dataLen);
					return ERROR;
				}

				uint8_t *ptr = cta_cmd;
				memcpy(ptr, sc_T14EmmCmd, sizeof(sc_T14EmmCmd));	// copy card command
				ptr[4] = dataLen + ADDRLEN;					// set card command emm size
				ptr += sizeof(sc_T14EmmCmd);
				emm += 3;
				memset(ptr, 0, ADDRLEN);					// clear addr range
				memcpy(ptr, emm, l);						// copy addr bytes
				ptr += ADDRLEN;
				emm += l;
				memcpy(ptr, &emm[2], dataLen);				// copy emm bytes]
				cta_lr = 0;
				if(reader_cmd2icc(reader, cta_cmd, cta_cmd[4] + 5, cta_res, &cta_lr) || cta_lr < 2)
				{
					return ERROR;
				}

				if(csystem_data->l2b_active && cta_lr >= 10 && cta_lr <= CTA_RES_LEN)
				{
					int32_t emm_enc_len = cta_lr - 2;
					irdeto_l2b_des_cbc_decrypt(csystem_data->camkey, csystem_data->iv,
											   cta_res, emm_enc_len);
				}

				rdr_log_dbg(reader, D_EMM,"response %02X %02X %02X %02X %02X (%s)",
					cta_res[0], cta_res[1], cta_res[2], cta_res[3], cta_res[4],
					(((cta_res[cta_lr-2] == 0) || (cta_res[cta_lr-2] == 0x7B) || (cta_res[cta_lr-2] == 0x7C)) ? "OK" : "ERROR"));

				if((cta_res[cta_lr-2] == 0x7B) || (cta_res[cta_lr-2] == 0x7C)) // chid already written or chid already up to date
				{
					return SKIPPED;
				}

				if(cta_res[cta_lr-2] == 0x00)
				{
					return OK;
				}

				return ERROR; // all other
			}
		}
		else
		{
			rdr_log_dbg(reader, D_EMM, "addrlen %d > %d", l, ADDRLEN);
			return ERROR;
		}
	}
	else
	{
		rdr_log_dbg(reader, D_EMM, "EMM skipped since its hexserial or base doesnt match with this card!");
		return SKIPPED;
	}
}

static int32_t irdeto_card_info(struct s_reader *reader)
{
	def_resp;
	int32_t i, p;
	struct irdeto_data *csystem_data = reader->csystem_data;

	cs_clear_entitlement(reader); // reset the entitlements

	uint8_t sc_T14GetChannelIds[] = { 0x02, 0x04, 0x00, 0x00, 0x01, 0x00 };
	uint8_t sc_T14GetCountryCode2[] = { 0x02, 0x0B, 0x00, 0x00, 0x00 };
	uint8_t sc_T0Code[] = { 0xD2, 0x16, 0x00, 0x00, 0x01 , 0x37 };
	uint8_t sc_T0Prid[] = { 0xD2, 0x08, 0x00, 0x00, 0x02, 0x00, 0x00 };
	uint8_t sc_T0_Cmd[] = { T0GET, 0xFE, 0x00, 0x00, 0x00 };

	/*
	 * ContryCode2
	 */
	int32_t anspadd = 0;
	bool cc2_ok = false;
	if(csystem_data->t0 == 1)
	{
		anspadd = 8;
		if(irdeto_t0_get_resp(reader, sc_T0Code, sizeof(sc_T0Code), T0GET, 0x00, 0x00,
							  cta_res, &cta_lr, 6) != OK)
		{
			return ERROR;
		}
		uint16_t cc2_status = 0;
		if(!irdeto_t0_validate_frame(cta_res, cta_lr, (uint8_t)(cta_lr - 2), &cc2_status))
		{
			return ERROR;
		}
		cc2_ok = (cc2_status == 0x0000 && cta_lr >= (uint16_t)(anspadd + 10 + 2));
	}
	else
	{
		cta_lr = 0;
		if(reader_cmd2icc(reader, sc_T14GetCountryCode2, sizeof(sc_T14GetCountryCode2), cta_res, &cta_lr) ||
		   cta_lr < 2 || cta_lr > CTA_RES_LEN)
		{
			return ERROR;
		}
		cc2_ok = (cta_lr >= 12 && b2i(2, cta_res + cta_lr - 2) == 0x0000);
	}

	if(cc2_ok)
	{
		rdr_log_dbg(reader, D_READER, "max chids: %d, %d, %d, %d",
				cta_res[6 + anspadd], cta_res[7 + anspadd], cta_res[8 + anspadd], cta_res[9 + anspadd]);

		/*
		 * Provider 2
		 */
		for(i = p = 0; i < reader->nprov && i < CS_MAXPROV; i++)
		{
			int32_t j, k, chid, first = 1;
			char t[32];

			if(reader->prid[i][4] != 0xff)
			{
				p++;
				sc_T0Prid[3] = i;
				sc_T14GetChannelIds[3] = i; // provider at index i
				j = 0;

				while(j < 256)
				{
					uint16_t payload_end = 0;
					if(csystem_data->t0 == 1)
					{
						int32_t crc = 63;
						sc_T0Prid[5] = j;
						crc ^= 0x01;
						crc ^= 0x02;
						crc ^= 0x04;
						crc ^= sc_T0Prid[2];
						crc ^= sc_T0Prid[3];
						crc ^= (sc_T0Prid[4] - 1);
						crc ^= sc_T0Prid[5];
						sc_T0Prid[6] = crc;
						cta_lr = 0;
						if(reader_cmd2icc(reader, sc_T0Prid, sizeof(sc_T0Prid), cta_res, &cta_lr) ||
						   cta_lr < 2 || cta_lr > CTA_RES_LEN)
						{
							return ERROR;
						}
						uint8_t sw1 = cta_res[cta_lr - 2];
						uint8_t anslength = cta_res[cta_lr - 1];

						if((sw1 != 0x90 && sw1 != 0x61) || anslength == 0x09)
						{
							break;
						}
						if(anslength == 0 || anslength + 2 > CTA_RES_LEN)
						{
							return ERROR;
						}

						sc_T0_Cmd[4] = anslength;
						cta_lr = 0;
						uint16_t chid_status = 0;
						if(reader_cmd2icc(reader, sc_T0_Cmd, sizeof(sc_T0_Cmd), cta_res, &cta_lr) ||
						   !irdeto_t0_validate_frame(cta_res, cta_lr, anslength, &chid_status))
						{
							return ERROR;
						}

						if(chid_status != 0x0000 || cta_lr < (uint16_t)(anspadd + 6 + 3) || cta_res[10] == 0xFF)
						{
							break;
						}

						payload_end = cta_lr - 3;
						anspadd = 8;
					}
					else
					{
						sc_T14GetChannelIds[5] = j; // chid at index j for provider at index i
						cta_lr = 0;
						if(reader_cmd2icc(reader, sc_T14GetChannelIds, sizeof(sc_T14GetChannelIds), cta_res, &cta_lr) ||
						   cta_lr < 2 || cta_lr > CTA_RES_LEN)
						{
							return ERROR;
						}
						if(b2i(2, cta_res + cta_lr - 2) != 0x0000 || cta_lr < 8)
						{
							break;
						}
						payload_end = cta_lr - 2;
					}

					for(k = anspadd; k + 6 <= payload_end; k += 6)
					{
						chid = b2i(2, cta_res + k);
						if(chid && chid != 0xFFFF)
						{
							time_t date, start_t, end_t;

							start_t = chid_date(reader, date = b2i(2, cta_res + k + 2), t, 16);
							end_t = chid_date(reader, date + cta_res[k + 4], t + 16, 16);

							// todo: add entitlements to list but produces a warning related to date variable
							cs_add_entitlement(reader, reader->caid, b2i(3, &reader->prid[i][1]), chid, 0, start_t, end_t, 3, 1);

							if(first)
							{
								rdr_log_sensitive(reader, "entitlements for provider: %d, id: {%06X}", p, b2i(3, &reader->prid[i][1]));
								first = 0;
							}
							rdr_log(reader, "chid: %04X, date: %s - %s", chid, t, t + 16);
						}
					}
					j++;
				}
			}
		}
	}
	rdr_log(reader, "ready for requests");
	return OK;
}

static void irdeto_card_done(struct s_reader *reader)
{
	if(reader->csystem_data)
	{
		l2b_zero_mem(reader->csystem_data, sizeof(struct irdeto_data));
	}
}

const struct s_cardsystem reader_irdeto =
{
	.desc              = "irdeto",
	.caids             = (uint16_t[]){ 0x06, 0x17, 0 },
	.do_emm            = irdeto_do_emm,
	.do_ecm            = irdeto_do_ecm,
	.card_info         = irdeto_card_info,
	.card_init         = irdeto_card_init,
	.card_done         = irdeto_card_done,
	.get_emm_type      = irdeto_get_emm_type,
	.get_emm_filter    = irdeto_get_emm_filter,
	.get_tunemm_filter = irdeto_get_tunemm_filter,
};

#endif
