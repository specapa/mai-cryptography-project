#include <stdio.h>
#include <string.h>
#include <stdint.h>

#define ROUNDS 32
#define KSIZE (ROUNDS * 3)
#define TSIZE (1 << 16)

typedef struct mcg_key {
    unsigned short val[KSIZE];
} mcg_key;

static unsigned short sboxes[8][64];
static unsigned short stable[TSIZE];

#define IN00 0x0036
#define IN01 0x06c0
#define IN02 0x6900
#define OUT0 0x000f
#define IN10 0x5048
#define IN11 0x2106
#define IN12 0x8411
#define OUT1 0x00f0
#define IN20 0x8601
#define IN21 0x4828
#define IN22 0x10c4
#define OUT2 0x3300
#define IN30 0x2980
#define IN31 0x9011
#define IN32 0x022a
#define OUT3 0xcc00

#define F(a, b, c) ( \
    (OUT0 & stable[((a) & IN00) | ((b) & IN01) | ((c) & IN02)]) | \
    (OUT1 & stable[((a) & IN10) | ((b) & IN11) | ((c) & IN12)]) | \
    (OUT2 & stable[((a) & IN20) | ((b) & IN21) | ((c) & IN22)]) | \
    (OUT3 & stable[((a) & IN30) | ((b) & IN31) | ((c) & IN32)]))

static const char *digits[8] = {
    "2003311002303321122002231331011203122220300301313123311212201003",
    "3113202103301202321001322003132103221231210330101320210230110233",
    "2301302301103012103221123203032131020330203312013013022113212012",
    "1332231100033021100120123122023321033000223113323310112312012002",
    "0223001210213301211013323103223003021231213210233033201302100121",
    "2213203031020321003113022013113230213012032123121302012110303203",
    "0330032130032132122131121023021010033332211012212331002302103102",
    "3103230202313110223110231002231010310211302222030302233031111023"
};

static void mcg_init(void) {
    static int ready = 0;
    static int sbits[8][6] = {
        {2, 5, 6, 9, 11, 13}, {1, 4, 7, 10, 8, 14},
        {3, 6, 8, 13, 0, 15}, {12, 14, 1, 2, 4, 10},
        {0, 10, 3, 14, 6, 12}, {7, 8, 12, 15, 1, 5},
        {9, 15, 5, 11, 2, 7}, {11, 13, 0, 4, 3, 9}
    };
    int i, j;
    if (ready) return;
    for (j = 0; j < 8; j++) {
        for (i = 0; i < 64; i++) {
            sboxes[j][i] = (unsigned short)((digits[j][i] - '0') << (2 * j));
        }
    }
    for (i = 0; i < TSIZE; i++) {
        stable[i] = 0;
        for (j = 0; j < 8; j++) {
            stable[i] |= sboxes[j][
                ((i >> sbits[j][0]) & 1) |
                (((i >> sbits[j][1]) & 1) << 1) |
                (((i >> sbits[j][2]) & 1) << 2) |
                (((i >> sbits[j][3]) & 1) << 3) |
                (((i >> sbits[j][4]) & 1) << 4) |
                (((i >> sbits[j][5]) & 1) << 5)];
        }
    }
    ready = 1;
}

static void mcg_block_encrypt(unsigned char *blk, mcg_key *key) {
    unsigned short r0, r1, r2, r3, a, b, c;
    int i;
    unsigned short *ek;
    r0 = blk[0] | (blk[1] << 8);
    r1 = blk[2] | (blk[3] << 8);
    r2 = blk[4] | (blk[5] << 8);
    r3 = blk[6] | (blk[7] << 8);
    ek = &(key->val[0]);
    for (i = 0; i < (ROUNDS / 4); i++) {
        a = r1 ^ *(ek++); b = r2 ^ *(ek++); c = r3 ^ *(ek++);
        r0 ^= F(a, b, c);
        a = r2 ^ *(ek++); b = r3 ^ *(ek++); c = r0 ^ *(ek++);
        r1 ^= F(a, b, c);
        a = r3 ^ *(ek++); b = r0 ^ *(ek++); c = r1 ^ *(ek++);
        r2 ^= F(a, b, c);
        a = r0 ^ *(ek++); b = r1 ^ *(ek++); c = r2 ^ *(ek++);
        r3 ^= F(a, b, c);
    }
    blk[0] = (unsigned char)r0; blk[1] = (unsigned char)(r0 >> 8);
    blk[2] = (unsigned char)r1; blk[3] = (unsigned char)(r1 >> 8);
    blk[4] = (unsigned char)r2; blk[5] = (unsigned char)(r2 >> 8);
    blk[6] = (unsigned char)r3; blk[7] = (unsigned char)(r3 >> 8);
}

static void mcg_block_decrypt(unsigned char *blk, mcg_key *key) {
    unsigned short r0, r1, r2, r3, a, b, c;
    int i;
    unsigned short *ek;
    r0 = blk[0] | (blk[1] << 8);
    r1 = blk[2] | (blk[3] << 8);
    r2 = blk[4] | (blk[5] << 8);
    r3 = blk[6] | (blk[7] << 8);
    ek = &(key->val[KSIZE]);
    for (i = 0; i < (ROUNDS / 4); i++) {
        c = r2 ^ *(--ek); b = r1 ^ *(--ek); a = r0 ^ *(--ek);
        r3 ^= F(a, b, c);
        c = r1 ^ *(--ek); b = r0 ^ *(--ek); a = r3 ^ *(--ek);
        r2 ^= F(a, b, c);
        c = r0 ^ *(--ek); b = r3 ^ *(--ek); a = r2 ^ *(--ek);
        r1 ^= F(a, b, c);
        c = r3 ^ *(--ek); b = r2 ^ *(--ek); a = r1 ^ *(--ek);
        r0 ^= F(a, b, c);
    }
    blk[0] = (unsigned char)r0; blk[1] = (unsigned char)(r0 >> 8);
    blk[2] = (unsigned char)r1; blk[3] = (unsigned char)(r1 >> 8);
    blk[4] = (unsigned char)r2; blk[5] = (unsigned char)(r2 >> 8);
    blk[6] = (unsigned char)r3; blk[7] = (unsigned char)(r3 >> 8);
}

static void mcg_keyset(unsigned char *key, mcg_key *ek) {
    int i, j;
    unsigned char k[2][8];
    mcg_init();
    memcpy(k[0], key, 8);
    memcpy(k[1], key + 8, 8);
    for (i = 0; i < KSIZE; i++) ek->val[i] = 0;
    for (i = 0; i < 2; i++) {
        for (j = 0; j < 32; j++) {
            mcg_block_encrypt(k[i], ek);
            ek->val[j * 3] ^= k[i][0] | (k[i][1] << 8);
            ek->val[j * 3 + 1] ^= k[i][2] | (k[i][3] << 8);
            ek->val[j * 3 + 2] ^= k[i][4] | (k[i][5] << 8);
        }
    }
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse(const char *s, unsigned char *out, int n) {
    int i;
    for (i = 0; i < n; i++) {
        int hi = hexval(s[i * 2]), lo = hexval(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

static void printhex(const unsigned char *p, int n) {
    int i;
    for (i = 0; i < n; i++) printf("%02x", p[i]);
}

int main(void) {
    static const char *cases[][2] = {
        {"00000000000000000000000000000000", "0000000000000000"},
        {"000102030405060708090a0b0c0d0e0f", "0000000000000000"},
        {"000102030405060708090a0b0c0d0e0f", "0001020304050607"},
        {"0123456789abcdeffedcba9876543210", "ffffffffffffffff"},
        {"000102030405060708090a0b0c0d0e0f", "08090a0b0c0d0e0f"},
        {"00112233445566778899aabbccddeeff", "0123456789abcdef"},
        {"ffffffffffffffffffffffffffffffff", "0000000000000000"},
        {"80000000000000000000000000000001", "0102030405060708"},
        {"0123456789abcdeffedcba9876543210", "0000000000000000"},
        {"fedcba98765432100123456789abcdef", "0f0e0d0c0b0a0908"},
    };
    int n = (int)(sizeof(cases) / sizeof(cases[0]));
    int i;
    for (i = 0; i < n; i++) {
        unsigned char key[16], blk[8], orig[8];
        mcg_key ek;
        parse(cases[i][0], key, 16);
        parse(cases[i][1], blk, 8);
        memcpy(orig, blk, 8);
        mcg_keyset(key, &ek);
        mcg_block_encrypt(blk, &ek);
        printhex(key, 16);
        printf(" ");
        printhex(orig, 8);
        printf(" ");
        printhex(blk, 8);
        mcg_block_decrypt(blk, &ek);
        printf(" ");
        printhex(blk, 8);
        printf("\n");
    }
    return 0;
}
