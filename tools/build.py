#!/usr/bin/env python3
"""Package source-only module, no runtime configuration, logs or test data."""
import pathlib, zipfile, hashlib, stat
root=pathlib.Path(__file__).resolve().parents[1]; source=root/'module'; out=root/'dist';out.mkdir(exist_ok=True)
name='YS-Hardening-v2.3.0-beta1.zip'; target=out/name
with zipfile.ZipFile(target,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for p in sorted(source.rglob('*')):
        if not p.is_file():continue
        if p.is_symlink():raise ValueError('Unexpected symlink')
        rel=p.relative_to(source).as_posix()
        if p.name in {'manager-family','profile.conf','disable','remove','boot.log','config','pending'} or p.suffix=='.log':raise ValueError('Runtime file: '+rel)
        info=zipfile.ZipInfo(rel,date_time=(2026,11,28,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.create_system=3;info.external_attr=(stat.S_IFREG | (0o755 if p.suffix=='.sh' else 0o644))<<16
        z.writestr(info,p.read_bytes())
with zipfile.ZipFile(target) as z:
    assert z.testzip() is None
    assert {'module.prop','control.sh','webroot/index.html','webroot/app.js','webui.sh','service.sh'} <= set(z.namelist())
checksum=hashlib.sha256(target.read_bytes()).hexdigest();(out/(name+'.sha256')).write_text(f'{checksum}  {name}\n');print(target, checksum)
