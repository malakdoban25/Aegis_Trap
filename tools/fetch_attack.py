"""
Download MITRE ATT&CK Enterprise v20.1 and keep only the technique list the
threat report needs (Malak approved the download, 2026-12-12):

    python tools/fetch_attack.py

Downloads enterprise-attack-20.1.json (55,277,605 bytes) from the official
mitre-attack/attack-stix-data repository into backend/attack/ (gitignored),
then writes backend/attack_techniques.json (committed, small): every current
technique and sub-technique ID with its name and tactics. Revoked and
deprecated techniques are left out, so a report that cites one is corrected.

v20.1 is pinned on purpose: insight_schema.STAGES uses ATT&CK v20 tactics.

ATT&CK is (c) The MITRE Corporation; reproduced under its terms of use
(https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
"""

import json
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION = "20.1"
FILENAME = f"enterprise-attack-{VERSION}.json"
URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
       f"enterprise-attack/{FILENAME}")
EXPECTED_SIZE = 55_277_605
DOWNLOAD_DIR = os.path.join(ROOT, "backend", "attack")
OUT = os.path.join(ROOT, "backend", "attack_techniques.json")
TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def download():
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)
    path = os.path.join(DOWNLOAD_DIR, FILENAME)
    if os.path.isfile(path) and os.path.getsize(path) == EXPECTED_SIZE:
        print(f"already downloaded: {path}")
        return path
    print(f"downloading {URL} ...")
    req = urllib.request.Request(URL, headers={"User-Agent": "aegis-trap-fetch-attack/1.0"})
    with urllib.request.urlopen(req, timeout=300) as r, open(path + ".part", "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    size = os.path.getsize(path + ".part")
    if size != EXPECTED_SIZE:
        os.remove(path + ".part")
        sys.exit(f"unexpected size {size} (expected {EXPECTED_SIZE}); nothing saved")
    os.replace(path + ".part", path)
    print(f"saved {path} ({size} bytes)")
    return path


def extract(bundle):
    """{technique id: {"name": ..., "tactics": [...]}} for current techniques."""
    out = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next((r.get("external_id") for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not isinstance(ext, str) or not TECHNIQUE_ID.match(ext):
            continue
        tactics = sorted({p.get("phase_name") for p in obj.get("kill_chain_phases", [])
                          if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")})
        out[ext] = {"name": str(obj.get("name", ""))[:200], "tactics": tactics}
    return dict(sorted(out.items()))


def main():
    path = download()
    with open(path, encoding="utf-8") as f:
        bundle = json.load(f)
    techniques = extract(bundle)
    if len(techniques) < 300:
        sys.exit(f"only {len(techniques)} techniques found: not writing {OUT}")
    doc = {"source": f"MITRE ATT&CK Enterprise v{VERSION} ({FILENAME})",
           "license": "(c) The MITRE Corporation, ATT&CK terms of use",
           "techniques": techniques}
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=0, ensure_ascii=False)
        f.write("\n")
    subs = sum("." in t for t in techniques)
    print(f"wrote {OUT}: {len(techniques)} techniques ({subs} sub-techniques)")


if __name__ == "__main__":
    main()
