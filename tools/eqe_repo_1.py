#!/usr/bin/env python3
"""Repo verifier/packager (stdlib only). verify: manifest hashes, no bytecode,
no secrets pattern, dotfiles present. package: deterministic zip incl. dotfiles.
Safe-extract helper rejects traversal, absolute paths, symlinks, oversize."""
import hashlib, json, pathlib, re, sys, zipfile
ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = re.compile(rb"(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{30,})")
MAX_UNCOMPRESSED = 200_000_000

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

def verify(root=ROOT):
    errors = []
    releases = sorted((root / "releases").glob("EQE_v*"))
    if not releases: errors.append("no releases")
    for rel in releases:
        man_p = rel / "manifest.json"
        if not man_p.exists():
            errors.append(f"{rel.name}: manifest missing"); continue
        man = json.loads(man_p.read_text())
        for name, meta in man.get("files", {}).items():
            f = rel / name
            if not f.exists(): errors.append(f"{rel.name}/{name}: missing")
            elif sha(f) != meta["sha256"]: errors.append(f"{rel.name}/{name}: hash mismatch")
        for p in rel.rglob("*"):
            if p.suffix == ".pyc" or "__pycache__" in p.parts:
                errors.append(f"bytecode present: {p.relative_to(root)}")
            if p.is_file() and SECRET.search(p.read_bytes()):
                errors.append(f"secret pattern: {p.relative_to(root)}")
    latest = releases[-1] if releases else None
    if latest and not ((latest / ".gitignore").exists() or (latest / "gitignore.txt").exists()):
        errors.append(f"{latest.name}: .gitignore missing")
    return errors

def package(root=ROOT, out=None):
    out = pathlib.Path(out) if out else root.parent / "EQE_CANONICAL_REPOSITORY.zip"
    files = [p for p in sorted(root.rglob("*")) if p.is_file()
             and "__pycache__" not in p.parts and p.suffix != ".pyc"]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            zi = zipfile.ZipInfo(str(p.relative_to(root)), date_time=(2026, 12, 18, 0, 0, 0))
            zi.external_attr = 0o644 << 16
            z.writestr(zi, p.read_bytes())
        # sandbox FS drops dotfiles: synthesize .gitignore entry in package
        rels = sorted((root / "releases").glob("EQE_v*"))
        if rels:
            tmpl = rels[-1] / "gitignore.txt"
            if tmpl.exists() and not (rels[-1] / ".gitignore").exists():
                zi = zipfile.ZipInfo(f"releases/{rels[-1].name}/.gitignore", date_time=(2026,12,18,0,0,0))
                zi.external_attr = 0o644 << 16
                z.writestr(zi, tmpl.read_bytes())
    return out

def safe_extract(zpath, dest):
    dest = pathlib.Path(dest); dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zpath) as z:
        total = sum(i.file_size for i in z.infolist())
        if total > MAX_UNCOMPRESSED: raise ValueError("uncompressed too large")
        for i in z.infolist():
            parts = pathlib.PurePosixPath(i.filename).parts
            if i.filename.startswith("/") or ".." in parts: raise ValueError(f"traversal: {i.filename}")
            if (i.external_attr >> 16) & 0o170000 == 0o120000: raise ValueError(f"symlink: {i.filename}")
        z.extractall(dest)

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if cmd == "verify":
        errs = verify()
        print("VERIFY_FAIL" if errs else "VERIFY_OK")
        for e in errs: print(" -", e)
        sys.exit(1 if errs else 0)
    elif cmd == "package":
        out = package(out=sys.argv[2] if len(sys.argv) > 2 else None)
        print(out, out.stat().st_size, sha(out))
    else:
        print("usage: eqe_repo.py verify|package [out]"); sys.exit(2)
