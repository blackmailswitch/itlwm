#include "h_pre.inc"
#include "crypto_new.inc"
int main(){u256_t gx={{0xd898c296,0xf4a13945,0x2deb33a0,0x77037d81,0x63a440f2,0xf8bce6e5,0xe12c4247,0x6b17d1f2}};
 u256_t gy={{0x37bf51f5,0xcbb64068,0x6b315ece,0x2bce3357,0x7c0f9e16,0x8ee7eb4a,0xfe1a7f9b,0x4fe342e2}};
 p256_pt_t G={gx,gy,0};srand(1);
 for(int n=0;n<300;n++){uint8_t b[32];for(int i=0;i<32;i++)b[i]=rand();if(n==0)memset(b,0,32),b[31]=1; if(n==1)memset(b,0,32),b[31]=2;
  u256_t k;u256_from_be(&k,b);p256_pt_t R;p256_scalar_mul(&R,&k,&G);uint8_t x[32],y[32];u256_to_be(x,&R.x);u256_to_be(y,&R.y);
  for(int i=0;i<32;i++)printf("%02x",b[i]);printf(" ");for(int i=0;i<32;i++)printf("%02x",x[i]);for(int i=0;i<32;i++)printf("%02x",y[i]);printf("\n");}
 /* add: 5G + 7G == 12G */
 u256_t k5={{5}},k7={{7}},k12={{12}};p256_pt_t a,b,c,d;p256_scalar_mul(&a,&k5,&G);p256_scalar_mul(&b,&k7,&G);p256_scalar_mul(&d,&k12,&G);p256_point_add(&c,&a,&b);
 fprintf(stderr,"add ok=%d\n",!memcmp(&c.x,&d.x,32)&&!memcmp(&c.y,&d.y,32));
}
