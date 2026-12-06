#include "h_pre.inc"
#include "crypto_new.inc"
static void ph(const char*l,const uint8_t*b,int n){printf("%s ",l);for(int i=0;i<n;i++)printf("%02x",b[i]);printf("\n");}
int main(){u256_t gx;
 uint8_t sta[6]={2,0,0,0,0,1},ap[6]={0,0x11,0x22,0x33,0x44,0x55};
 p256_pt_t PWE; sae_derive_pwe(&PWE,sta,ap,(const uint8_t*)"mysecretpassword",16);
 uint8_t ra[32],ma[32],rb[32],mb[32];for(int i=0;i<32;i++){ra[i]=i+1;ma[i]=0x40+i;rb[i]=0x80+i;mb[i]=0xa0-i;}
 ra[0]=1;ma[0]=1;rb[0]=1;mb[0]=1;
 u256_t Ra,Ma,Rb,Mb,Sa,Sb;u256_from_be(&Ra,ra);u256_from_be(&Ma,ma);u256_from_be(&Rb,rb);u256_from_be(&Mb,mb);
 mod_add(&Sa,&Ra,&Ma,&P256_R);mod_add(&Sb,&Rb,&Mb,&P256_R);
 p256_pt_t Ea,Eb;p256_scalar_mul(&Ea,&Ma,&PWE);p256_point_neg(&Ea,&Ea);p256_scalar_mul(&Eb,&Mb,&PWE);p256_point_neg(&Eb,&Eb);
 p256_pt_t T1,T2,Ka,Kb;
 p256_scalar_mul(&T1,&Sb,&PWE);p256_point_add(&T2,&T1,&Eb);p256_scalar_mul(&Ka,&Ra,&T2);
 p256_scalar_mul(&T1,&Sa,&PWE);p256_point_add(&T2,&T1,&Ea);p256_scalar_mul(&Kb,&Rb,&T2);
 if(memcmp(&Ka.x,&Kb.x,32)){puts("K mismatch");return 1;}
 uint8_t ss[32],ks[32],salt[32]={0},cb[32],kp[64];u256_to_be(ss,&Ka.x);sae_hmac_sha256(salt,32,ss,32,ks);
 u256_t c;mod_add(&c,&Sa,&Sb,&P256_R);u256_to_be(cb,&c);sae_kdf_sha256(ks,32,"SAE KCK and PMK",cb,32,kp,512);
 uint8_t b[32];u256_to_be(b,&Sa);ph("Sa",b,32);u256_to_be(b,&Ea.x);ph("Eax",b,32);ph("KCK",kp,32);ph("PMK",kp+32,32);ph("PMKID",cb,16);}
