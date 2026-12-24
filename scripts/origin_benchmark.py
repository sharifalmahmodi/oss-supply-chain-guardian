"""Measure origin blindness on real public manifests (convenience sample).

Ground truth is parsed independently from each manifest's own origin
fields; inventory comes from oss_guardian parsers. Usage:
  PYTHONPATH=src python3 scripts/origin_benchmark.py MANIFEST_DIR
Manifest files are named <label>-<canonical name>, e.g. rails-Gemfile.lock.
"""
from __future__ import annotations
import json, re, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from oss_guardian.parsers import parse_file  # noqa
from oss_guardian.models import normalize_name

CANON = ["Gemfile.lock","Cargo.lock","go.mod","yarn.lock","package-lock.json","poetry.lock","Pipfile.lock","requirements.txt"]
ECO = {"Gemfile.lock":"rubygems","Cargo.lock":"crates","go.mod":"go","yarn.lock":"npm","package-lock.json":"npm","poetry.lock":"pypi","Pipfile.lock":"pypi","requirements.txt":"pypi"}

def canon(name):
    for c in CANON:
        if name.endswith(c): return c
    return None

def gt_gem(text):
    out=[]; section=None; remote=None; in_specs=False
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section=line.strip(); in_specs=False; remote=None; continue
        m=re.match(r"\s+remote:\s*(\S+)",line)
        if m: remote=m.group(1)
        if line.strip()=="specs:": in_specs=True; continue
        m=re.match(r"^    ([A-Za-z0-9._-]+) \(([^)]+)\)",line)
        if in_specs and m and section in ("GIT","PATH"):
            out.append((m.group(1), section.lower(), remote))
    return out

def gt_cargo(text):
    out=[]
    for block in re.split(r"\[\[package\]\]", text)[1:]:
        name=re.search(r'^name = "([^"]+)"',block,re.M)
        src=re.search(r'^source = "([^"]+)"',block,re.M)
        if not name: continue
        if src is None: out.append((name.group(1),"workspace",None))
        elif src.group(1).startswith("git+"): out.append((name.group(1),"git",src.group(1)))
    return out

def gt_go(text):
    req=set(re.findall(r"^\s*([\w./~-]+)\s+v[^\s]+",text,re.M))
    out=[]
    for m in re.finditer(r"^\s*([\w./~-]+)(?:\s+v[^\s]+)?\s*=>\s*(.+?)\s*$",text,re.M):
        if m.group(1) in req: out.append((m.group(1),"replaced",m.group(2)))
    return out

def gt_yarn(text):
    out=[]
    for m in re.finditer(r'^\s+resolution:\s*"((?:@[^/"]+/)?[^@"]+)@(workspace|portal|link):([^"]*)"',text,re.M):
        out.append((m.group(1),m.group(2),m.group(3)))
    return out

def gt_npm(text):
    data=json.loads(text); out=[]
    for path,meta in (data.get("packages") or {}).items():
        if not path or not isinstance(meta,dict): continue
        resolved=str(meta.get("resolved") or "")
        if meta.get("link") or (resolved and not resolved.startswith("http")):
            name=meta.get("name") or path.rsplit("node_modules/",1)[-1]
            out.append((name,"link",resolved or None))
    return out

def gt_poetry(text):
    out=[]
    try:
        import tomllib; data=tomllib.loads(text)
        for p in data.get("package") or []:
            src=p.get("source") or {}
            if src.get("type") in ("git","directory","url","file"):
                out.append((p["name"],src["type"],src.get("url") or src.get("reference")))
    except Exception: pass
    return out

def gt_req(text):
    out=[]
    for raw in text.splitlines():
        line=raw.strip()
        m=re.search(r"#egg=([A-Za-z0-9._-]+)",line)
        if re.match(r"^(-e|--editable)\s",line) or re.match(r"^(git|hg|svn|bzr)\+",line):
            out.append(((m.group(1) if m else line.split()[-1].rstrip("/").rsplit("/",1)[-1]),"vcs/editable",line))
        elif " @ " in line and "://" in line:
            out.append((line.split(" @ ")[0].strip(),"url",line.split(" @ ")[1].strip()))
    return out

GT={"Gemfile.lock":gt_gem,"Cargo.lock":gt_cargo,"go.mod":gt_go,"yarn.lock":gt_yarn,
    "package-lock.json":gt_npm,"poetry.lock":gt_poetry,"requirements.txt":gt_req}

def main(root):
    rows=[]; tot_inv=tot_gt=tot_drop=tot_reg=tot_ok=0
    for path in sorted(Path(root).iterdir()):
        c=canon(path.name)
        if not c or c not in GT: continue
        text=path.read_text(encoding="utf-8",errors="replace")
        with tempfile.TemporaryDirectory() as tmp:
            canon_path=Path(tmp)/c; canon_path.write_text(text,encoding="utf-8")
            inv=parse_file(canon_path)
        gt=GT[c](text)
        by_name={}
        for p in inv: by_name.setdefault(normalize_name(p.ecosystem,p.name),[]).append(p)
        drop=reg=ok=0; examples=[]
        seen=set()
        for name,kind,ref in gt:
            key=(normalize_name(ECO[c],name),kind)
            if key in seen: continue
            seen.add(key)
            cands=by_name.get(normalize_name(ECO[c],name),[])
            if not cands:
                drop+=1; examples.append(f"{name} [{kind}] dropped")
            elif any(getattr(p,"origin","registry")!="registry" for p in cands):
                ok+=1
            elif any(p.version for p in cands):
                reg+=1; examples.append(f"{name} [{kind}] queried as registry {cands[0].version}")
            else:
                reg+=1; examples.append(f"{name} [{kind}] origin lost (unpinned)")
        rows.append({"file":path.name,"inventory":len(inv),"non_registry_ground_truth":len(seen),
                     "dropped":drop,"treated_as_registry":reg,"origin_preserved":ok,
                     "examples":examples[:6]})
        tot_inv+=len(inv); tot_gt+=len(seen); tot_drop+=drop; tot_reg+=reg; tot_ok+=ok
    result={"sample":"real public manifests, convenience sample, fetched 2026-12-24",
            "manifests":rows,"totals":{"inventory":tot_inv,"non_registry_ground_truth":tot_gt,
            "dropped":tot_drop,"treated_as_registry":tot_reg,"origin_preserved":tot_ok,
            "affected_share_of_inventory_pct":round(100*(tot_drop+tot_reg)/tot_inv,2) if tot_inv else None}}
    print(json.dumps(result,indent=2))
    return result

if __name__=="__main__":
    main(sys.argv[1] if len(sys.argv)>1 else ".")
