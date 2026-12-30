"""gen_operation_roots.py [ROOT] : data/operation_roots.json, the libraries that the scanner's own tables name (the catalogue of operations, the
symmetric table, libcalls, components) and tools/operation_libraries.json, the public libraries that a count over 62 trees found unnamed.
No name is typed in here."""
import sys,re,json
from pathlib import Path
R=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]; sys.path.insert(0,str(R/'src'))
from qrp_mcp import assets, operations,symuse,libcalls,components
from qrp_mcp.notuse import _Places,_SPELLED
ext=lambda s:'.'+(s.get('file') or '').rsplit('.',1)[-1].lower()
SN=[s for d in operations.catalogue() for e in d['ecosystems'] for s in e['spellings'] if s.get('snippet') and s.get('source')!='none']
W=re.compile(r'[A-Za-z_]\w*',re.A); T=symuse.table()['languages']
def alternatives(key):                       # (a|b).c -> a.c b.c ; {} and classes end the name
    out=['']
    for part in re.split(r'(\([^()]*\)\??)',key):
        if part.startswith('('): out=[o+a for o in out for a in part.strip('()?').split('|')+([''] if part.endswith('?') else [])]
        else: out=[o+part for o in out]
    return out
c_names,classes,cs=set(),set(),set(); go,rs,java,csns=set(),set(),set(),set()
def calls(s):
    p=_Places(s['snippet'],ext(s))
    for i,ch in enumerate(p.bare):
        if ch=='(':
            q=p.callee(i)
            if q and not p.defines(q[0],q[1],i): yield p.segments(*q)
for s in SN:
    e,x=ext(s),s['snippet']
    if e in('.c','.cpp'): c_names|={g[-1] for g in calls(s) if len(g)==1 and ('_' in g[0] or g[0][:1].isupper())}
    elif e=='.go': go|={m for m in re.findall(r'"([a-z0-9.-]+(?:/[\w.-]+)+)"',x) if not m.startswith(('math/',))}
    elif e=='.rs': rs|=set(re.findall(r'\buse\s+(\w+)',x))
    elif e in('.java','.kt'):
        java|={m.rsplit('.',1)[0] if m.rsplit('.',1)[1] else m[:-1] for m in re.findall(r'\bimport\s+([\w.]+)',x)}; classes|={g[0] for g in calls(s) if g[0][:1].isupper() and len(g)<3}
    elif e=='.cs': csns|=set(re.findall(r'\busing\s+([\w.]+);',x)); cs|={g[0] for g in calls(s) if g[0][:1].isupper() and len(g)<3}
for k in T['Go']['rules']: go|={a.rsplit('.',1)[0] for a in alternatives(k) if '/' in a}
for k in T['Rust']['rules']: rs|={re.split(r'[.{]',a)[0] for a in alternatives(k)}
for k in T['Java']['rules']:
    for a in alternatives(k):
        q=a.split('.'); i=next((i for i,w in enumerate(q) if w[:1].isupper() or w.startswith('{')),0)
        if i: java.add('.'.join(q[:i])); classes|={w for w in q[i:i+1] if W.fullmatch(w)}
for k in T['C#']['rules']:
    for a in alternatives(k):
        for n in ('System.Security.Cryptography','Org.BouncyCastle','BCrypt.Net','Konscious.Security.Cryptography','Microsoft.AspNetCore.Cryptography'):
            if a.startswith(n+'.'): csns.add(n); q=a[len(n)+1:].split('.')[0]; cs|={q} if W.fullmatch(q) else set()
for k in T['C']['rules']: c_names|={a for a in alternatives(k) if W.fullmatch(a)}
for l in libcalls.__dict__.values():
    for lib in (l if isinstance(l,(list,tuple)) else ()):
        if isinstance(lib,libcalls.Lib):
            for m in lib.modules:
                if '/' in m and '.' in m.split('/')[0]: go.add(m)
                elif lib.lang in('rs','rust'): rs.add(m.split('::')[0])
# A family of names with three members or more is the library's own: crypto/* of Go, BCrypt* and Crypt* of Windows, SHA256_Init.
for parent in ('crypto/','golang.org/x/crypto/'):
    if sum(x.startswith(parent) for x in go)>2: go={x for x in go if not x.startswith(parent)}|{parent}
camel={}
for n in c_names:
    m=re.match(r'([A-Z]+[a-z]+)[A-Z]',n)
    if m and '_' not in n: camel.setdefault(m.group(1),set()).add(n)
py,js=set(),set()
for s in SN:
    x=s['snippet']
    if ext(s)=='.py': py|={(a or b).split(' as ')[0].strip().split('.')[0] for a,b in re.findall(r'(?m)^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import|import[ \t]+([\w.]+))',x)}
    elif ext(s) in('.js','.ts','.mjs'): js|=set(re.findall(r'''(?:from|require\()[ \t]*['"]([^'"]+)['"]''',x))
for k in T['Python']['rules']: py|={a.split('.')[0] for a in alternatives(k) if '.' in a}
for k in T['JS']['rules']: js|={re.split(r'(?<=\w)\.(?!js\b)|/\[|\(|\{',a.replace('(.js)?',''))[0].rstrip('/') for a in alternatives(k)}
more=json.loads((R/'tools/operation_libraries.json').read_text(encoding='utf-8')); add=lambda k:{e['name'] for e in more[k]}
go|=add('go'); rs|=add('rust')
# The packages whose name in a manifest already says cryptography (assets.DEPENDENCY_FAMILIES); web3 does much else.
deps=assets.DEPENDENCY_FAMILIES
py|={assets._py_module(p) for p in deps['pypi']}; js|=set(deps['npm'])-{'web3'}; go|=set(deps['go'])-{'golang.org/x/crypto'}; rs|={p.replace('-','_') for p in deps['cargo']}
java={x for x in java if not x.startswith('java.util')}
generic={'System','java.math','java.util','java.io','java.nio.charset','java.nio.file'}
module=re.search(r'\((RSA\|[^)]*)\)',components._MODULE_API.pattern).group(1).split('|')
prefixes=set(components._PREFIXES)|{m+'_' for m in module}|{n.split('_')[0]+'_' for n in c_names if '_' in n and len(n.split('_')[0])>1 and sum(o.startswith(n.split('_')[0]+'_') for o in c_names)>2}
prefixes|={k for k,v in camel.items() if len(v)>2}|{n[:-4] for n in c_names if n.endswith('_Init')}
d={'about':"Libraries of cryptography that the scanner's own tables name: generated by tools/gen_operation_roots.py from the catalogue of operations, symuse.json, libcalls, components and tools/operation_libraries.json. notuse asks it whether a call goes to a known library.",
 'c_prefixes':sorted(prefixes|{'crypto_'}|add('c_prefixes')),'c_names':sorted(c_names|{'X25519','X448'}),'go':sorted(x for x in go if x not in('os','strings')),'rust':sorted(x for x in rs if x not in('std','core','alloc','crate','super','self','rand') and W.fullmatch(x)),
 'java':sorted(java-generic|add('java')),'java_classes':sorted(classes-{'System','String','BigInteger','Integer','Math','Value','Random','ThreadLocalRandom','Security'}),'cs_classes':sorted(cs-{'Console','Encoding','System','F','Random','Security','Crypto'}|add('cs_classes')),'cs_names':sorted(add('cs_names')),
 'python':sorted(py-{'os','numpy','random','setuptools','secrets',''}|add('python')),'js':sorted({x for x in js if x and x[0]!='.'}|add('js')),'js_globals':sorted(add('js_globals')),'families':sorted({x.lower() for x in components.FAMILY}|{w.replace('-','_') for v in _SPELLED.values() for w in v if len(w)>2 and w[0].isalpha() and '.' not in w}-{'nistp','elliptic','publicencrypt','privatedecrypt','privateencrypt','publicdecrypt','hellman','diffie','miller','sect','pss','bls'})}
o=R/'src/qrp_mcp/data/operation_roots.json'; o.write_text(json.dumps(d,indent=0,ensure_ascii=False)+'\n',encoding='utf-8',newline='\n')
for k,v in d.items(): print(k,len(v),v if isinstance(v,str) else v[:400] if k!='c_names' else v[:260])
