#!/usr/bin/env python3
"""Differential test of number/text helpers. usage: fuzz_num.py <seed> <count> <oracle dll> <rust host>"""
import random,struct,subprocess,sys
import compare
seed,n,dll,host=int(sys.argv[1]),int(sys.argv[2]),sys.argv[3],sys.argv[4]
R=random.Random(seed)
h=lambda d:struct.pack('>d',d).hex().upper()
def nan(x):
    try: v=int(x,16)&(2**63-1)
    except ValueError: return False
    return v>0x7FF0<<48
def dbl():
    k=R.randrange(11)
    if k==9: return R.choice([1,1,1,-1,3,5])*2.0**R.randint(-1074,1000)
    if k==10: return struct.unpack(">d",struct.pack(">Q",(R.randint(1,2046)<<52)+R.choice([0,1,2,2**52-1])))[0]
    if k==0: return struct.unpack('>d',R.randbytes(8))[0]
    if k==1: return float(R.randint(-300,300))
    if k==2: return R.randint(-10**6,10**6)/10**R.randint(0,8)
    if k==3: return R.choice([0.0,-0.0,float('inf'),float('-inf'),float('nan'),5e-324,1.7976931348623157e308,.5,1.5,2.5,.05,.25,1e15,1e16,123456789012345680.,-1.,-.5,-.9999,255.,256.,2**31,2**31-1.,-2.**31,2**32,2**32-1.,2.**63,2**64,1e22,9.5,99.5,.95,.095,.0095])
    if k==4: return R.uniform(-1,1)*10**R.randint(-20,20)
    if k==5: return round(R.uniform(-1000,1000),R.randint(0,5))
    if k==6: return struct.unpack('>f',struct.pack('>f',R.uniform(-1e5,1e5)))[0]
    if k==7: return R.randint(-2**40,2**40)*.5
    return R.uniform(-5e9,5e9)
AL=list("0123456789")*3+list("+-.,eExXyYabcfFz ()\t$%\x00;/")+["\u00b5","\u00a0","\u0660"]
def st():
    k=R.randrange(8)
    if k==0: return ''.join(R.choice(AL) for _ in range(R.randint(0,8)))
    if k==1: return repr(dbl())
    if k==2: return '0x'+''.join(R.choice('0123456789abcdefABCDEFg ') for _ in range(R.randint(0,18)))
    if k==3: return '0y'+''.join(R.choice('0101012') for _ in range(R.randint(0,66)))
    if k==4: return R.choice(['',' ','  ','\t'])+str(R.randint(-2**65,2**65)>>R.randint(0,66))+R.choice(['','.5',',7',' ','x','e2'])
    if k==5: return R.choice(['Infinity','-Infinity','NaN','-NaN','+infinity','inf','nan',' NaN ','1,234','1.2.3','--','-','+','0x','0y','0x+5','0x-5','0x0x5','.5','5.','-.5','1e5','1e+5','1e-400','1e400','1e','(5)','5-',' 5 ','5 6'])
    if k==6: return f"{dbl():.{R.randint(0,20)}f}"
    return f"{dbl():.{R.randint(0,18)}e}"
def esc(s): return ''.join(c if 32<=ord(c)<127 and c!='\\' else '\\u%04X'%ord(c) for c in s)
def fm():
    k=R.randrange(6)
    if k==0: return ''.join(R.choice('0123456789.-CBIWLDRTXeE ') for _ in range(R.randint(0,6)))
    return R.choice(['','-'])+R.choice(['',str(R.randint(0,20)),'0'+str(R.randint(0,12))])+R.choice(['','.'+str(R.randint(0,18))])+R.choice(['','','E','e'])+R.choice('CBIWLDRTXRT')
L=[]
for _ in range(n):
    k=R.randrange(13)
    if k==0: L.append('fmt\t'+h(dbl()))
    elif k==1: L.append(f"cust\t{h(dbl())}\t0"+('.'+'0'*R.randint(1,17) if R.random()<.8 else '')+R.choice(['','E+000','e+000']))
    elif k==2: L.append('parse\t'+esc(st()))
    elif k==3: L.append('val\t'+esc(st()))
    elif k==4: L.append('hex\t'+esc(''.join(R.choice('0123456789abcdefABCDEF'*4+'gx+- ') for _ in range(R.randint(0,8)))))
    elif k==5: L.append(f'round\t{h(dbl())}\t{R.randint(0,16)}')
    elif k==6: L.append('cast\t'+h(dbl()))
    elif k<11:
        t=R.choice('iidds'); p=str(R.choice([R.randint(-300,300),R.randint(-2**63,2**63-1),R.randint(-2**33,2**33)])) if t=='i' else h(dbl()) if t=='d' else esc(st())
        L.append(f'res\t{t}\t{p}\t{esc(fm())}')
    elif k==11: L.append('iniint\t'+esc(st()))
    else: L.append('enc\t'+esc(''.join(R.choice('abcXYZ019_-. +%\u00e4\u20ac') for _ in range(R.randint(0,20)))+R.choice(['.prg','']))+'\t'+esc(''.join(R.choice('abcK19') for _ in range(R.randint(0,6)))))
i='\n'.join(L)+'\n'
o=subprocess.run(['dotnet',dll,'num'],input=i.encode(),capture_output=True).stdout.decode().split('\n')
r=subprocess.run([host,'num'],input=i.encode(),capture_output=True).stdout.decode().split('\n')
o,r=([compare.kind(l) if l.startswith('EX ') else l for l in x] for x in (o,r))
bad=0
for a,b,c in zip(L,o,r):
    # NaN sign/payload is outside the claim: neither language specifies it
    if b!=c and not (a.startswith('round') and nan(b) and nan(c)):
        bad+=1
        if bad<=25: print(repr(a),'\n   C#  ',b,'\n   Rust',c)
print(f'seed {seed}: {len(L)} cases, {bad} differences, lines {len(o)}/{len(r)}'); sys.exit(bad!=0 or len(o)!=len(r))
