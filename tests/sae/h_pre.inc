#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#define MIN(a,b) ((a)<(b)?(a):(b))
#define htole16(x) (x)
typedef unsigned int u_int;
typedef struct { unsigned char k[256]; int kl; HMAC_CTX *c; } HMAC_SHA256_CTX_;
typedef struct { HMAC_CTX *c; } HMAC_SHA256_CTX;
static void HMAC_SHA256_Init(HMAC_SHA256_CTX*x,const void*k,u_int l){x->c=HMAC_CTX_new();HMAC_Init_ex(x->c,k,l,EVP_sha256(),0);}
static void HMAC_SHA256_Update(HMAC_SHA256_CTX*x,const void*d,u_int l){HMAC_Update(x->c,d,l);}
static void HMAC_SHA256_Final(uint8_t*o,HMAC_SHA256_CTX*x){unsigned n=32;HMAC_Final(x->c,o,&n);HMAC_CTX_free(x->c);}
#define explicit_bzero(p,n) memset(p,0,n)
