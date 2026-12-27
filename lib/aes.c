
/*
   Copyright (C) 2025 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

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

/* Changed for PhotoWoven on 2026-12-27: one block of AES uses the AES
 * instructions of ARMv8 processors where the compiler targets them.
 * See PHOTOWOVEN-CHANGES.md. */

#include "aes.h"

/* Use Apple's CommonCrypto only where it actually exists; otherwise fall
 * back to the portable reference AES implementation, e.g. when building
 * with a toolchain that doesn't see Apple's framework headers at all. */
#if defined(__APPLE__) && defined(HAVE_COMMONCRYPTO_COMMONCRYPTOR_H)
#include "aes_apple.h"
#else
#include "aes_reference.h"
#endif

#if defined(__aarch64__) && defined(__ARM_FEATURE_AES) && !defined(__ARM_BIG_ENDIAN)
/* The signature of a message (AES-CMAC) comes here for every 16 bytes. */
#include <arm_neon.h>
#include <string.h>

void AES128_ECB_encrypt(uint8_t* input, const uint8_t* key, uint8_t *output) {
        static const uint8_t rcon[10] = {
                0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
        };
        uint8x16_t b = vld1q_u8(input), rk = vld1q_u8(key);
        uint32_t w[4], t;
        int i;

        memcpy(w, key, 16);
        for (i = 0; i < 10; i++) {
                b = vaeseq_u8(b, rk);
                if (i < 9) {
                        b = vaesmcq_u8(b);
                }
                /* The next key of the round. The four columns are equal, so
                 * ShiftRows changes nothing and only SubBytes is left. */
                t = vgetq_lane_u32(vreinterpretq_u32_u8(vaeseq_u8(
                        vreinterpretq_u8_u32(vdupq_n_u32(w[3])), vdupq_n_u8(0))), 0);
                w[0] ^= ((t >> 8) | (t << 24)) ^ rcon[i];
                w[1] ^= w[0];
                w[2] ^= w[1];
                w[3] ^= w[2];
                rk = vreinterpretq_u8_u32(vld1q_u32(w));
        }
        vst1q_u8(output, veorq_u8(b, rk));
}

#else
void AES128_ECB_encrypt(uint8_t* input, const uint8_t* key, uint8_t *output) {
#if defined(__APPLE__) && defined(HAVE_COMMONCRYPTO_COMMONCRYPTOR_H)
AES128_ECB_encrypt_apple(input, key, output);
#else
AES128_ECB_encrypt_reference(input, key, output);
#endif
}
#endif /* ARMv8 AES instructions */
