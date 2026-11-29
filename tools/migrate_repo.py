#!/usr/bin/env python3
"""Stage a checked migration of the known flat v1.8.0 repository, without committing."""
import argparse, hashlib, json, pathlib, shutil, subprocess, sys
src=pathlib.Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser(description=__doc__);a.add_argument('checkout',type=pathlib.Path);a.add_argument('--apply',action='store_true');args=a.parse_args();dst=args.checkout.resolve()
def git(*cmd):return subprocess.check_output(['git','-C',str(dst),*cmd])
def fail(message):raise SystemExit('REFUSED: '+message)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
if pathlib.Path(git('rev-parse','--show-toplevel').decode().strip()).resolve()!=dst:fail('Specify the root of a separate git checkout')
if dst==src or src in dst.parents or dst in src.parents:fail('Source and checkout must be separate')
if git('status','--porcelain','--untracked-files=all'):fail('Checkout has uncommitted or untracked changes')
branch=git('branch','--show-current').decode().strip()
if not branch or branch in ('main','master'):fail('Create a separate release branch first')
old=json.loads((src/'tools/v180-flat-baseline.json').read_text());tracked=set(git('ls-files','-z').decode().rstrip('\0').split('\0'))
remove=[]
for name,hashvalue in old.items():
 p=dst/name
 if name in tracked:
  if p.is_symlink() or not p.is_file() or digest(p)!=hashvalue:fail('Existing module file differs from the accepted v1.8.0 flat baseline: '+name)
  remove.append(name)
if 'module.prop' not in remove:fail('Expected flat v1.8.0 module.prop not found; review manually')
add=[]
for p in sorted(src.rglob('*')):
 if not p.is_file():continue
 rel=p.relative_to(src);name=rel.as_posix()
 if any(part in ('.git','dist','__pycache__') for part in rel.parts) or p.suffix=='.pyc':continue
 q=dst/rel
 if any(parent.is_symlink() for parent in q.parents if parent!=dst and dst in parent.parents):fail('Symlink parent: '+name)
 if q.exists() or q.is_symlink():
  if q.is_symlink() or not q.is_file() or q.read_bytes()!=p.read_bytes():fail('Would overwrite a non-identical file: '+name)
  continue
 add.append((p,q,name))
print(f'Plan: remove {len(remove)} exact baseline files; add {len(add)} source files; preserve unrelated files.')
if not args.apply:print('Dry run only. Rerun with --apply after reviewing.');sys.exit(0)
for name in remove:subprocess.run(['git','-C',str(dst),'rm','--',name],check=True,stdout=subprocess.DEVNULL)
for p,q,name in add:q.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,q)
if add:subprocess.run(['git','-C',str(dst),'add','--',*[name for p,q,name in add]],check=True)
print('Staged migration. Review git diff --cached before committing. No network requests were made.')
