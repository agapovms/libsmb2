/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2019 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU Lesser General Public License as published by
   the Free Software Foundation; either version 2.1 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU Lesser General Public License for more details.

   You should have received a copy of the GNU Lesser General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/
/* Changed for PhotoWoven on 2026-12-27: AES-CCM uses the AES instructions of
 * ARMv8 processors where the compiler targets them. See PHOTOWOVEN-CHANGES.md. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif 

#include <stdio.h>
#include <string.h>

#include "compat.h"

#include "portable-endian.h"
#include "aes.h"
#include "aes128ccm.h"

#ifndef HAVE_OPENSSL

static void aes_ccm_generate_b0(unsigned char *nonce, size_t nlen,
                                size_t alen, size_t plen, size_t mlen,
                                unsigned char *buf)
{
        uint32_t len;

        memset(buf, 0, 16);
        if (alen) {
                buf[0] |= 0x40;                   /* Adata */
        }
        buf[0] |= (((mlen - 2) / 2) << 3) & 0x38; /* M' */
        buf[0] |= (15 - nlen - 1) & 0x07;         /* L' */

        len = htobe32((uint32_t)plen);
        memcpy(&buf[12], &len, 4);
        memcpy(&buf[1], nonce, nlen);
}

static inline void bxory(unsigned char *b, unsigned char *y, size_t num)
{
        int i;

        for(i = 0; i < (int)num; i++) {
                b[i] = b[i] ^ y[i];
        }
}

#if defined(__aarch64__) && defined(__ARM_FEATURE_AES) && !defined(__ARM_BIG_ENDIAN)
/* AES-CCM with the AES instructions of the processor: the key expanded once
 * per pass over a message and each block ten rounds of two instructions. The
 * portable code below expands the key again for every 16-byte block and runs
 * AES a byte at a time, which limited a sealed transfer to about 20 MB/s. The
 * results are the same. The state is all on the stack, so contexts on several
 * threads do not share anything. */
#include <arm_neon.h>

static inline uint32_t armv8_sub_word(uint32_t w)
{
        /* The four columns are equal, so ShiftRows changes nothing and only
         * SubBytes is left. */
        return vgetq_lane_u32(vreinterpretq_u32_u8(
                vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), vdupq_n_u8(0))), 0);
}

static void armv8_expand_key(const unsigned char *key, uint8x16_t rk[11])
{
        static const uint8_t rcon[10] = {
                0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
        };
        uint32_t w[4], t;
        int i;

        rk[0] = vld1q_u8(key);
        memcpy(w, key, 16);
        for (i = 0; i < 10; i++) {
                t = armv8_sub_word(w[3]);
                w[0] ^= ((t >> 8) | (t << 24)) ^ rcon[i];
                w[1] ^= w[0];
                w[2] ^= w[1];
                w[3] ^= w[2];
                rk[i + 1] = vreinterpretq_u8_u32(vld1q_u32(w));
        }
}

static inline uint8x16_t armv8_encrypt(uint8x16_t b, const uint8x16_t rk[11])
{
        int r;

        for (r = 0; r < 9; r++) {
                b = vaesmcq_u8(vaeseq_u8(b, rk[r]));
        }
        return veorq_u8(vaeseq_u8(b, rk[9]), rk[10]);
}

static void ccm_generate_T(unsigned char *key,
                           unsigned char *nonce, size_t nlen,
                           unsigned char *aad, size_t alen,
                           unsigned char *p, size_t plen,
                           unsigned char *m, size_t mlen)
{
        uint8x16_t rk[11], y;
        unsigned char b[16];
        uint16_t l;

        armv8_expand_key(key, rk);
        aes_ccm_generate_b0(nonce, nlen, alen, plen, mlen, &b[0]);
        y = armv8_encrypt(vld1q_u8(b), rk);

        /* Aad: the first block starts with its length */
        if (alen) {
                memset(b, 0, 16);
                l = htobe16((uint16_t)alen);
                memcpy(b, &l, 2);
                l = (alen > 14) ? 14 : (uint16_t)alen;
                memcpy(&b[2], aad, l);
                aad  += l;
                alen -= l;
                y = armv8_encrypt(veorq_u8(y, vld1q_u8(b)), rk);
        }
        while (alen) {
                memset(b, 0, 16);
                l = (alen > 16) ? 16 : (uint16_t)alen;
                memcpy(b, aad, l);
                aad  += l;
                alen -= l;
                y = armv8_encrypt(veorq_u8(y, vld1q_u8(b)), rk);
        }

        /* Payload */
        for (; plen >= 16; p += 16, plen -= 16) {
                y = armv8_encrypt(veorq_u8(y, vld1q_u8(p)), rk);
        }
        if (plen) {
                memset(b, 0, 16);
                memcpy(b, p, plen);
                y = armv8_encrypt(veorq_u8(y, vld1q_u8(b)), rk);
        }

        vst1q_u8(b, y);
        memcpy(m, b, mlen);
}

/* The counter block without its number: flags and nonce */
static inline uint8x16_t armv8_counter_base(const unsigned char *nonce, size_t nlen)
{
        unsigned char s[16] = { 0 };

        s[0] = (15 - nlen - 1) & 0x07;
        memcpy(&s[1], nonce, nlen);
        return vld1q_u8(s);
}

/* Puts the block number, big-endian, at the end of the counter block. A nonce
 * of 12 or 13 bytes takes the place of the upper bytes of the number, which
 * are 0 in the messages that CCM permits with such a nonce. */
static inline uint8x16_t armv8_counter(uint8x16_t base, uint32_t i)
{
        return vorrq_u8(base, vreinterpretq_u8_u32(
                vsetq_lane_u32(htobe32(i), vdupq_n_u32(0), 3)));
}

static void ccm_generate_s(unsigned char *key, unsigned char *nonce, size_t nlen,
                           size_t plen _U_, int i, unsigned char *s)
{
        uint8x16_t rk[11];

        armv8_expand_key(key, rk);
        vst1q_u8(s, armv8_encrypt(armv8_counter(armv8_counter_base(nonce, nlen), i), rk));
}

static void aes_ccm_crypt(unsigned char *key,
                          unsigned char *nonce, size_t nlen,
                          unsigned char *p, size_t plen)
{
        uint8x16_t rk[11], c[8], base = armv8_counter_base(nonce, nlen);
        uint32_t i = 1;
        int j, r;

        armv8_expand_key(key, rk);

        /* Eight blocks at a time: the processor works on them in parallel */
        for (; plen >= 128; p += 128, plen -= 128, i += 8) {
                for (j = 0; j < 8; j++) {
                        c[j] = armv8_counter(base, i + j);
                }
                for (r = 0; r < 9; r++) {
                        for (j = 0; j < 8; j++) {
                                c[j] = vaesmcq_u8(vaeseq_u8(c[j], rk[r]));
                        }
                }
                for (j = 0; j < 8; j++) {
                        c[j] = veorq_u8(vaeseq_u8(c[j], rk[9]), rk[10]);
                        vst1q_u8(&p[j * 16], veorq_u8(vld1q_u8(&p[j * 16]), c[j]));
                }
        }
        for (; plen >= 16; p += 16, plen -= 16, i++) {
                c[0] = armv8_encrypt(armv8_counter(base, i), rk);
                vst1q_u8(p, veorq_u8(vld1q_u8(p), c[0]));
        }
        if (plen) {
                unsigned char s[16];

                vst1q_u8(s, armv8_encrypt(armv8_counter(base, i), rk));
                bxory(p, s, plen);
        }
}

#else /* the portable code */

static void ccm_generate_T(unsigned char *key,
                           unsigned char *nonce, size_t nlen,
                           unsigned char *aad, size_t alen,
                           unsigned char *p, size_t plen,
                           unsigned char *m, size_t mlen)
{
        unsigned char b[16] _U_, y[16]_U_;
        uint16_t l;

        aes_ccm_generate_b0(nonce, nlen, alen, plen, mlen, &b[0]);
        AES128_ECB_encrypt(b, key, y);

        /* Create Aad */
        if (alen) {
                /* First block */
                memset(b, 0, 16);
                l = htobe16((uint16_t)alen);
                memcpy(b, &l, 2);

                l = (alen > 14) ? 14 : (uint16_t)alen;
                memcpy(&b[2], aad, l);
                aad  += l;
                alen -= l;

                bxory(b, y, 16);
                AES128_ECB_encrypt(b, key, y);

                while (alen) {
                        memset(b, 0, 16);
                        l = (alen > 16) ? 16 : (uint16_t)alen;
                        memcpy(b, aad, l);
                        aad  += l;
                        alen -= l;

                        bxory(b, y, 16);
                        AES128_ECB_encrypt(b, key, y);
                }
        }

        /* Create Payload */
        while (plen) {
                memset(b, 0, 16);
                l = (plen > 16) ? 16 : (uint16_t)plen;
                memcpy(b, p, l);
                p    += l;
                plen -= l;

                bxory(b, y, 16);
                AES128_ECB_encrypt(b, key, y);
        }

        memcpy(m, y, mlen);
}

static void ccm_generate_s(unsigned char *key, unsigned char *nonce, size_t nlen,
                           size_t plen, int i, unsigned char *s)
{
        uint32_t l;

        memset(s, 0, 16);
        s[0] |= (15 - nlen - 1) & 0x07;

        l = htobe32(i);
        memcpy(&s[12], &l, 4);

        memcpy(&s[1], nonce, nlen);

        AES128_ECB_encrypt(s, key, s);
}

static void aes_ccm_crypt(unsigned char *key,
                          unsigned char *nonce, size_t nlen,
                          unsigned char *p, size_t plen)
{
        int j;
        size_t l;
        unsigned char s[16] _U_;

        j = 0;
        while (plen) {
                l = (plen > 16) ? 16 : plen;
                ccm_generate_s(key, nonce, nlen, plen, j + 1, &s[0]);
                bxory(&p[j * 16], &s[0], l);

                j++;
                plen -= l;
        }
}

#endif /* ARMv8 AES instructions or the portable code */

int aes128ccm_encrypt(unsigned char *key,
                       unsigned char *nonce, size_t nlen,
                       unsigned char *aad, size_t alen,
                       unsigned char *p, size_t plen,
                       unsigned char *m, size_t mlen)
{
        unsigned char s[16] _U_;

        ccm_generate_T(key, nonce, nlen, aad, alen, p, plen, m, mlen);
        ccm_generate_s(key, nonce, nlen, plen, 0, &s[0]);
        bxory(m, &s[0], mlen);

        aes_ccm_crypt(key, nonce, nlen, p, plen);

        return 0;
}

int aes128ccm_decrypt(unsigned char *key,
                      unsigned char *nonce, size_t nlen,
                      unsigned char *aad, size_t alen,
                      unsigned char *p, size_t plen,
                      unsigned char *m, size_t mlen)
{
        unsigned char s[16] _U_;
        unsigned char tmp[16];

        aes_ccm_crypt(key, nonce, nlen, p, plen);

        ccm_generate_T(key, nonce, nlen, aad, alen, p, plen, tmp, mlen);
        ccm_generate_s(key, nonce, nlen, plen, 0, &s[0]);
        bxory(tmp, &s[0], mlen);

        return memcmp(tmp, m, mlen);
}

#else /* HAVE_OPENSSL */

#include <limits.h>
#include <openssl/evp.h>

static int aes128ccm_openssl(int enc, unsigned char *key,
                             unsigned char *nonce, size_t nlen,
                             unsigned char *aad, size_t alen,
                             unsigned char *p, size_t plen,
                             unsigned char *m, size_t mlen)
{
        EVP_CIPHER_CTX *ctx;
        int outl, rc = -1;

        if (plen > INT_MAX || alen > INT_MAX) {
                return -1;
        }
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL) {
                return -1;
        }
        if (EVP_CipherInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL, enc) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)nlen, NULL) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)mlen, enc ? NULL : m) != 1 ||
            EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, enc) != 1 ||
            EVP_CipherUpdate(ctx, NULL, &outl, NULL, (int)plen) != 1 ||
            EVP_CipherUpdate(ctx, NULL, &outl, aad, (int)alen) != 1 ||
            EVP_CipherUpdate(ctx, p, &outl, p, (int)plen) != 1) {
                goto out;
        }
        if (enc && (EVP_CipherFinal_ex(ctx, p + outl, &outl) != 1 ||
                    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)mlen, m) != 1)) {
                goto out;
        }
        rc = 0;
 out:
        EVP_CIPHER_CTX_free(ctx);
        return rc;
}

int aes128ccm_encrypt(unsigned char *key,
                      unsigned char *nonce, size_t nlen,
                      unsigned char *aad, size_t alen,
                      unsigned char *p, size_t plen,
                      unsigned char *m, size_t mlen)
{
        return aes128ccm_openssl(1, key, nonce, nlen, aad, alen, p, plen, m, mlen);
}

int aes128ccm_decrypt(unsigned char *key,
                      unsigned char *nonce, size_t nlen,
                      unsigned char *aad, size_t alen,
                      unsigned char *p, size_t plen,
                      unsigned char *m, size_t mlen)
{
        return aes128ccm_openssl(0, key, nonce, nlen, aad, alen, p, plen, m, mlen);
}

#endif /* HAVE_OPENSSL */
