"""Writes tests/index-vectors.json from docs/index-format.md alone, sharing no code with src/.

Needs the `cryptography` package: python tests/index_vectors.py tests/index-vectors.json
"""
import hmac,hashlib,json,sys
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
def hkdf(h,k,info,n):
    prk=hmac.new(b'\0'*hashlib.new(h).digest_size,k,h).digest();o=b'';t=b'';i=1
    while len(o)<n: t=hmac.new(prk,t+info+bytes([i]),h).digest();o+=t;i+=1
    return o[:n]
def w(v,n):
    r=[]
    for _ in range(n): r.insert(0,v%3); v//=3
    assert v==0; return r
def width(n):
    k=0
    while 3**k<n:k+=1
    return k
def pack(t):
    t=t+[0]*(-len(t)%5);return bytes(t[i]*81+t[i+1]*27+t[i+2]*9+t[i+3]*3+t[i+4] for i in range(0,len(t),5))
def seal(key,nonce,entries,suite):
    h,name,tb={3:('sha384','aes-256-ctr-sha384',48),4:('sha512','aes-256-ctr-sha512',64)}[suite]
    L=sorted({l for _,l in entries});A=sorted({ord(c) for x,_ in entries for c in x})
    p=w(len(L)-1,4)
    for l in L:
        p+=w(len(l)-2,1)
        for c in l:p+=w(ord(c)-97,3)
    p+=w(len(A)-1,11)
    for a in A:p+=w(a,13)
    for x,l in entries:
        p+=w(L.index(l),width(len(L)))+w(len(x)-1,3)
        for c in x:p+=w(A.index(ord(c)),width(len(A)))
    ek=hkdf(h,key,f'strokepack/index/v3/enc/{name}'.encode(),32);mk=hkdf(h,key,f'strokepack/index/v3/mac/{name}'.encode(),tb)
    ks=Cipher(algorithms.AES(ek),modes.CTR(nonce+bytes(4))).encryptor().update(bytes(len(p)))
    k=[d for b in ks if b<243 for d in w(b,5)][:len(p)]
    f=b'SFI'+bytes([3,suite])+len(entries).to_bytes(4,'big')+len(p).to_bytes(4,'big')+nonce+pack([(a+b)%3 for a,b in zip(p,k)])
    return f+hmac.new(mk,f,h).digest()
key=bytes(range(32));nonce=bytes(range(100,112))
if __name__=="__main__":
    E1=[("cat","en"),("chat","fr"),("chat","vi"),("जयपुर","en"),("和平","en"),("a+🚀","en")]
    E2=[("a","en")]
    out={"key":key.hex(),"nonce":nonce.hex(),"files":[{"suite":s,"entries":[list(e) for e in es],"hex":seal(key,nonce,es,s).hex()} for s in (3,4) for es in (E1,E2)]}
    open(sys.argv[1],'w',encoding='utf-8',newline='\n').write(json.dumps(out,ensure_ascii=False,indent='\t')+'\n')
