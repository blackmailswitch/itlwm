import hmac,hashlib,struct
p=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
r=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
Gx=0x6b17d1e2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296;Gx=0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy=0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
def add(P,Q):
    if P is None:return Q
    if Q is None:return P
    if P[0]==Q[0] and (P[1]+Q[1])%p==0:return None
    l=((3*P[0]**2-3)*pow(2*P[1],-1,p) if P==Q else (Q[1]-P[1])*pow(Q[0]-P[0],-1,p))%p
    x=(l*l-P[0]-Q[0])%p;return (x,(l*(P[0]-x)-P[1])%p)
def mul(k,P):
    R=None
    while k:
        if k&1:R=add(R,P)
        P=add(P,P);k>>=1
    return R
def kdf(key,label,ctx,bits):
    out=b'';i=1
    while len(out)*8<bits:
        out+=hmac.new(key,struct.pack('<H',i)+label+ctx+struct.pack('<H',bits),hashlib.sha256).digest();i+=1
    return out[:bits//8]
sta=bytes([2,0,0,0,0,1]);ap=bytes.fromhex('001122334455');addrs=max(sta,ap)+min(sta,ap);pb=p.to_bytes(32,'big')
for c in range(1,41):
    seed=hmac.new(addrs,b'mysecretpassword'+bytes([c]),hashlib.sha256).digest()
    v=int.from_bytes(kdf(seed,b'SAE Hunting and Pecking',pb,256),'big')
    if v>=p:continue
    rhs=(v**3-3*v+int('5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',16))%p
    y=pow(rhs,(p+1)//4,p)
    if y*y%p!=rhs:continue
    if (y&1)!=(seed[31]&1):y=p-y
    PWE=(v,y);break
def bs(f):
    return int.from_bytes(bytes(f(i)&255 for i in range(32)),'big')
ra=bs(lambda i:i+1 if i else 1);ma=bs(lambda i:0x40+i if i else 1);rb=bs(lambda i:0x80+i if i else 1);mb=bs(lambda i:0xa0-i if i else 1)
sa=(ra+ma)%r;sb=(rb+mb)%r
neg=lambda P:(P[0],p-P[1])
Ea=neg(mul(ma,PWE));Eb=neg(mul(mb,PWE))
K=mul(ra,add(mul(sb,PWE),Eb))
ks=hmac.new(bytes(32),K[0].to_bytes(32,'big'),hashlib.sha256).digest()
cb=((sa+sb)%r).to_bytes(32,'big')
kp=kdf(ks,b'SAE KCK and PMK',cb,512)
print("Sa",'%064x'%sa);print("Eax",'%064x'%Ea[0]);print("KCK",kp[:32].hex());print("PMK",kp[32:].hex());print("PMKID",cb[:16].hex())
