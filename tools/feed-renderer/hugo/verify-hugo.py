#!/usr/bin/env python3
"""Verify locked source/build metadata and inspect fresh govulncheck JSON.
Run outside the offline image-build step with an already verified scanner.
"""
import argparse,hashlib,json,os,re,subprocess,struct
from pathlib import Path
ap=argparse.ArgumentParser();ap.add_argument('--source',required=True);ap.add_argument('--binary',required=True);ap.add_argument('--scanner',required=True);ap.add_argument('--scanner-sha256',required=True);ap.add_argument('--go',required=True);ap.add_argument('--output',required=True);a=ap.parse_args()
here=Path(__file__).resolve().parent;lock=json.loads((here/'hugo-source.lock.json').read_text());source=Path(a.source).resolve();binary=Path(a.binary).resolve();scanner=Path(a.scanner).resolve();output=Path(a.output).resolve();output.mkdir(parents=True,exist_ok=True)
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(scanner)==a.scanner_sha256,'scanner checksum mismatch'
for name in ['go.mod','go.sum']:assert sha(source/name)==lock['checksums']['derived_'+name.replace('.','_')+'_sha256'],name+' differs from derived lock'
tree=[]
for f in sorted(source.rglob('*')):
 if f.is_file() and 'vendor' not in f.relative_to(source).parts:
  tree.append(str(f.relative_to(source))+'\0'+sha(f)+'\n')
assert hashlib.sha256(''.join(tree).encode()).hexdigest()==lock['checksums']['derived_source_tree_sha256'],'source tree differs from archive plus reviewed dependency patch'
e=os.environ.copy();e.update({'GOENV':'off','GOWORK':'off','GOTOOLCHAIN':'local','GOPROXY':'off','GOSUMDB':'off','GOFLAGS':'-mod=vendor','CGO_ENABLED':'0','PATH':str(Path(a.go).resolve().parent)+os.pathsep+e.get('PATH',''),'GOCACHE':str(output/'cache'),'GOMODCACHE':str(output/'modcache'),'GOPATH':str(output/'gopath'),'TMPDIR':str(output/'tmp'),'GOTELEMETRYDIR':str(output/'telemetry')})
for name in ['cache','modcache','gopath','tmp','telemetry']:(output/name).mkdir(exist_ok=True)
assert subprocess.check_output([a.go,'env','GOVERSION'],env=e,text=True).strip()=='go1.27.5','exact compiler required'
info=subprocess.check_output([a.go,'version','-m',str(binary)],env=e,text=True);(output/'binary-buildinfo.txt').write_text(info)
assert ': go1.27.5\n' in info and 'CGO_ENABLED=0' in info and '-trimpath=true' in info
assert 'withdeploy' not in info and not re.search(r'dep\s+go.opentelemetry.io/',info),'unexpected deployment dependency surface'
for path in ['golang.org/x/net','golang.org/x/crypto','github.com/spf13/afero']:assert re.search(r'dep\s+'+re.escape(path)+r'\s+'+re.escape(lock['modules'][path])+r'(?:\s|$)',info),'module differs: '+path
assert 'openpgp' not in info.lower()
raw=binary.read_bytes()
if raw[:4]==b'\x7fELF':
 h=struct.unpack_from('<16sHHIQQQIHHHHHH',raw,0);types=[struct.unpack_from('<I',raw,h[5]+i*h[9])[0]for i in range(h[10])];assert h[2]==62 and 2 not in types and 3 not in types,'Linux candidate must be static x86-64 ELF without PT_INTERP/PT_DYNAMIC'
sinfo=subprocess.check_output([a.go,'version','-m',str(scanner)],env=e,text=True);(output/'scanner-buildinfo.txt').write_text(sinfo);assert re.search(r'mod\s+golang.org/x/vuln\s+v1\.11\.0(?:\s|$)',sinfo),'verified govulncheck1.11.0 required'
# No execution of the target binary is required.
records=[];decoder=json.JSONDecoder();cmd=[str(scanner),'-json','-mode=binary',str(binary)]
with (output/'govulncheck.jsonl').open('w')as out,(output/'govulncheck.stderr').open('w')as err:r=subprocess.run(cmd,cwd=source,env=e,stdout=out,stderr=err)
s=(output/'govulncheck.jsonl').read_text()
while s.strip():x,i=decoder.raw_decode(s.lstrip());s=s.lstrip()[i:];records.append(x)
findings=[x['finding'] for x in records if 'finding'in x];errors=[x for x in records if 'error'in x];configs=[x['config'] for x in records if 'config'in x]
summary={'binary_sha256':sha(binary),'scanner_sha256':sha(scanner),'scanner_buildinfo':sinfo,'command':cmd,'exit':r.returncode,'finding_records':len(findings),'finding_advisories':sorted({x['osv']for x in findings}),'errors':errors,'config':configs,'source_commit':lock['upstream']['commit'],'source_advisory_mapping':'See PROVENANCE.md and source lock. Main module(devel) is not a versioned source-advisory gate.','precision_limit':'Binary analysis may fall back to module precision for stripped executables. Verify both unstripped audit twin and release; retain source scan, source advisory review, and full renderer image/tool scans separately.'};(output/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
assert r.returncode==0 and configs and not findings and not errors,'vulnerability gate failed; raw results retained'
