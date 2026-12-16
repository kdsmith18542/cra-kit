// SPDX-License-Identifier: Apache-2.0
/*
 * SHA-256 / SHA-512 from FIPS 180-4, written for cra-kit to keep the
 * zero-runtime-dependency property (no libcrypto link; static-musl
 * friendly). Pinned by known-answer vectors in tests/test_graph.c.
 * Integrity hashes only: signing (Ed25519 v1.0, ML-DSA-65 dual-sig
 * v1.1) stays behind docs/05-PQC-ASSESSMENT.md agility contract.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include "crypto.h"
#include "keys.h"

#define CRA_HASH_FILE_CAP (1024ull * 1024ull * 1024ull)
static const char HEX[] = "0123456789abcdef";
static void to_hex(const unsigned char *in, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) { out[2*i] = HEX[in[i] >> 4]; out[2*i+1] = HEX[in[i] & 15]; }
    out[2*n] = '\0';
}

/* SHA-256 */
static const uint32_t K256[64] = {
0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};
#define ROR32(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void sha256_block(cra_sha256_t *c, const unsigned char *p) {
    uint32_t w[64];
    for (int i=0;i<16;i++) w[i]=((uint32_t)p[4*i]<<24)|((uint32_t)p[4*i+1]<<16)|((uint32_t)p[4*i+2]<<8)|p[4*i+3];
    for (int i=16;i<64;i++) {
        uint32_t s0=ROR32(w[i-15],7)^ROR32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=ROR32(w[i-2],17)^ROR32(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=c->state[0],b=c->state[1],d=c->state[3],e=c->state[4],f=c->state[5],g=c->state[6],h=c->state[7],cc=c->state[2];
    for (int i=0;i<64;i++) {
        uint32_t S1=ROR32(e,6)^ROR32(e,11)^ROR32(e,25), ch=(e&f)^(~e&g);
        uint32_t t1=h+S1+ch+K256[i]+w[i];
        uint32_t S0=ROR32(a,2)^ROR32(a,13)^ROR32(a,22), mj=(a&b)^(a&cc)^(b&cc);
        uint32_t t2=S0+mj; h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    c->state[0]+=a;c->state[1]+=b;c->state[2]+=cc;c->state[3]+=d;
    c->state[4]+=e;c->state[5]+=f;c->state[6]+=g;c->state[7]+=h;
}
void cra_sha256_init(cra_sha256_t *c) {
    static const uint32_t H[8]={0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    memcpy(c->state,H,sizeof H); c->bitlen=0; c->block_len=0;
}
void cra_sha256_update(cra_sha256_t *c, const void *data, size_t len) {
    const unsigned char *p=data; c->bitlen+=(uint64_t)len*8u;
    while (len) { size_t t=64-c->block_len; if(t>len)t=len;
        memcpy(c->block+c->block_len,p,t); c->block_len+=t; p+=t; len-=t;
        if (c->block_len==64){sha256_block(c,c->block);c->block_len=0;} }
}
void cra_sha256_final(cra_sha256_t *c, unsigned char out[32]) {
    uint64_t bits=c->bitlen; c->block[c->block_len++]=0x80;
    if (c->block_len>56){while(c->block_len<64)c->block[c->block_len++]=0;sha256_block(c,c->block);c->block_len=0;}
    while(c->block_len<56)c->block[c->block_len++]=0;
    for(int i=7;i>=0;i--)c->block[c->block_len++]=(unsigned char)(bits>>(8*i));
    sha256_block(c,c->block);
    for(int i=0;i<8;i++){out[4*i]=(unsigned char)(c->state[i]>>24);out[4*i+1]=(unsigned char)(c->state[i]>>16);out[4*i+2]=(unsigned char)(c->state[i]>>8);out[4*i+3]=(unsigned char)c->state[i];}
    memset(c,0,sizeof *c);
}
void cra_sha256_hex(const void *d, size_t n, char out[65]) {
    cra_sha256_t c; unsigned char dig[32]; cra_sha256_init(&c); cra_sha256_update(&c,d,n); cra_sha256_final(&c,dig); to_hex(dig,32,out);
}

/* SHA-512 */
static const uint64_t K512[80] = {
0x428a2f98d728ae22ull,0x7137449123ef65cdull,0xb5c0fbcfec4d3b2full,0xe9b5dba58189dbbcull,
0x3956c25bf348b538ull,0x59f111f1b605d019ull,0x923f82a4af194f9bull,0xab1c5ed5da6d8118ull,
0xd807aa98a3030242ull,0x12835b0145706fbeull,0x243185be4ee4b28cull,0x550c7dc3d5ffb4e2ull,
0x72be5d74f27b896full,0x80deb1fe3b1696b1ull,0x9bdc06a725c71235ull,0xc19bf174cf692694ull,
0xe49b69c19ef14ad2ull,0xefbe4786384f25e3ull,0x0fc19dc68b8cd5b5ull,0x240ca1cc77ac9c65ull,
0x2de92c6f592b0275ull,0x4a7484aa6ea6e483ull,0x5cb0a9dcbd41fbd4ull,0x76f988da831153b5ull,
0x983e5152ee66dfabull,0xa831c66d2db43210ull,0xb00327c898fb213full,0xbf597fc7beef0ee4ull,
0xc6e00bf33da88fc2ull,0xd5a79147930aa725ull,0x06ca6351e003826full,0x142929670a0e6e70ull,
0x27b70a8546d22ffcull,0x2e1b21385c26c926ull,0x4d2c6dfc5ac42aedull,0x53380d139d95b3dfull,
0x650a73548baf63deull,0x766a0abb3c77b2a8ull,0x81c2c92e47edaee6ull,0x92722c851482353bull,
0xa2bfe8a14cf10364ull,0xa81a664bbc423001ull,0xc24b8b70d0f89791ull,0xc76c51a30654be30ull,
0xd192e819d6ef5218ull,0xd69906245565a910ull,0xf40e35855771202aull,0x106aa07032bbd1b8ull,
0x19a4c116b8d2d0c8ull,0x1e376c085141ab53ull,0x2748774cdf8eeb99ull,0x34b0bcb5e19b48a8ull,
0x391c0cb3c5c95a63ull,0x4ed8aa4ae3418acbull,0x5b9cca4f7763e373ull,0x682e6ff3d6b2b8a3ull,
0x748f82ee5defb2fcull,0x78a5636f43172f60ull,0x84c87814a1f0ab72ull,0x8cc702081a6439ecull,
0x90befffa23631e28ull,0xa4506cebde82bde9ull,0xbef9a3f7b2c67915ull,0xc67178f2e372532bull,
0xca273eceea26619cull,0xd186b8c721c0c207ull,0xeada7dd6cde0eb1eull,0xf57d4f7fee6ed178ull,
0x06f067aa72176fbaull,0x0a637dc5a2c898a6ull,0x113f9804bef90daeull,0x1b710b35131c471bull,
0x28db77f523047d84ull,0x32caab7b40c72493ull,0x3c9ebe0a15c9bebcull,0x431d67c49c100d4cull,
0x4cc5d4becb3e42b6ull,0x597f299cfc657e2aull,0x5fcb6fab3ad6faecull,0x6c44198c4a475817ull};
#define ROR64(x,n) (((x)>>(n))|((x)<<(64-(n))))
static void sha512_block(cra_sha512_t *c, const unsigned char *p) {
    uint64_t w[80];
    for(int i=0;i<16;i++){uint64_t v=0;for(int j=0;j<8;j++)v=(v<<8)|p[8*i+j];w[i]=v;}
    for(int i=16;i<80;i++){
        uint64_t s0=ROR64(w[i-15],1)^ROR64(w[i-15],8)^(w[i-15]>>7);
        uint64_t s1=ROR64(w[i-2],19)^ROR64(w[i-2],61)^(w[i-2]>>6);
        w[i]=w[i-16]+s0+w[i-7]+s1;}
    uint64_t a=c->state[0],b=c->state[1],cc=c->state[2],d=c->state[3],e=c->state[4],f=c->state[5],g=c->state[6],h=c->state[7];
    for(int i=0;i<80;i++){
        uint64_t S1=ROR64(e,14)^ROR64(e,18)^ROR64(e,41),ch=(e&f)^(~e&g),t1=h+S1+ch+K512[i]+w[i];
        uint64_t S0=ROR64(a,28)^ROR64(a,34)^ROR64(a,39),mj=(a&b)^(a&cc)^(b&cc),t2=S0+mj;
        h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;}
    c->state[0]+=a;c->state[1]+=b;c->state[2]+=cc;c->state[3]+=d;
    c->state[4]+=e;c->state[5]+=f;c->state[6]+=g;c->state[7]+=h;
}
void cra_sha512_init(cra_sha512_t *c) {
    static const uint64_t H[8]={0x6a09e667f3bcc908ull,0xbb67ae8584caa73bull,0x3c6ef372fe94f82bull,0xa54ff53a5f1d36f1ull,0x510e527fade682d1ull,0x9b05688c2b3e6c1full,0x1f83d9abfb41bd6bull,0x5be0cd19137e2179ull};
    memcpy(c->state,H,sizeof H); c->bitlen_lo=0;c->bitlen_hi=0;c->block_len=0;
}
void cra_sha512_update(cra_sha512_t *c, const void *data, size_t len) {
    const unsigned char *p=data; uint64_t add=(uint64_t)len*8u;
    c->bitlen_lo+=add; if(c->bitlen_lo<add)c->bitlen_hi++;
    while(len){size_t t=128-c->block_len; if(t>len)t=len;
        memcpy(c->block+c->block_len,p,t);c->block_len+=t;p+=t;len-=t;
        if(c->block_len==128){sha512_block(c,c->block);c->block_len=0;}}
}
void cra_sha512_final(cra_sha512_t *c, unsigned char out[64]) {
    uint64_t lo=c->bitlen_lo,hi=c->bitlen_hi; c->block[c->block_len++]=0x80;
    if(c->block_len>112){while(c->block_len<128)c->block[c->block_len++]=0;sha512_block(c,c->block);c->block_len=0;}
    while(c->block_len<112)c->block[c->block_len++]=0;
    for(int i=7;i>=0;i--)c->block[c->block_len++]=(unsigned char)(hi>>(8*i));
    for(int i=7;i>=0;i--)c->block[c->block_len++]=(unsigned char)(lo>>(8*i));
    sha512_block(c,c->block);
    for(int i=0;i<8;i++)for(int j=0;j<8;j++)out[8*i+j]=(unsigned char)(c->state[i]>>(56-8*j));
    memset(c,0,sizeof *c);
}
void cra_sha512_hex(const void *d, size_t n, char out[129]) {
    cra_sha512_t c; unsigned char dig[64]; cra_sha512_init(&c); cra_sha512_update(&c,d,n); cra_sha512_final(&c,dig); to_hex(dig,64,out);
}

int cra_random_bytes(void *buf, size_t n) {
    unsigned char *p = buf;
    size_t got = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

int cra_hash_file(const char *path, char sha256_hex[65], char sha512_hex[129]) {
    if (sha256_hex) sha256_hex[0]='\0';
    if (sha512_hex) sha512_hex[0]='\0';
    if (!path || !*path) return -1;
    struct stat st;
    FILE *f=fopen(path,"rb"); if(!f) return -1;
    if (fstat(fileno(f),&st)!=0 || !S_ISREG(st.st_mode) ||
        st.st_size<0 || (unsigned long long)st.st_size>CRA_HASH_FILE_CAP) {
        fclose(f);
        return -1;
    }
    cra_sha256_t c256; cra_sha512_t c512; cra_sha256_init(&c256); cra_sha512_init(&c512);
    unsigned char buf[16384]; size_t r; unsigned long long total=0;
    while((r=fread(buf,1,sizeof buf,f))>0){
        total+=r; if(total>CRA_HASH_FILE_CAP){fclose(f);return -1;}
        if(sha256_hex)cra_sha256_update(&c256,buf,r);
        if(sha512_hex)cra_sha512_update(&c512,buf,r);
    }
    int err=ferror(f); fclose(f); if(err) return -1;
    if(sha256_hex){unsigned char d[32];cra_sha256_final(&c256,d);to_hex(d,32,sha256_hex);}
    if(sha512_hex){unsigned char d[64];cra_sha512_final(&c512,d);to_hex(d,64,sha512_hex);}
    return 0;
}

