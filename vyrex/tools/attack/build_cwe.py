"""Make services/api/app/data/cwe.json from MITRE's list of weaknesses.

    curl -sSfLo cwe.zip https://cwe.mitre.org/data/csv/1000.csv.zip      (on a connected machine)
    python3 -I tools/attack/build_cwe.py cwe.zip

{"CWE-787": ["Out-of-bounds Write", "The product writes data past the end, or before the beginning, of the intended buffer."], ...}
"""
import csv
import io
import json
import sys
import zipfile
from pathlib import Path

# Names people use, where MITRE's own is a sentence.
USUAL = {"79": "Cross-site scripting", "89": "SQL injection", "22": "Path traversal", "78": "OS command injection", "77": "Command injection", "94": "Code injection",
         "119": "Memory buffer error", "200": "Exposure of sensitive information", "352": "Cross-site request forgery", "918": "Server-side request forgery",
         "843": "Type confusion", "601": "Open redirect", "611": "XML external entity", "434": "Upload of a dangerous file", "120": "Classic buffer overflow"}

z = zipfile.ZipFile(sys.argv[1])
name = next(n for n in z.namelist() if n.endswith(".csv"))
rows = csv.DictReader(io.StringIO(z.read(name).decode("utf-8")))
out = {}
for r in rows:
    out[f"CWE-{r['CWE-ID']}"] = [USUAL.get(r["CWE-ID"]) or " ".join(r["Name"].split()), " ".join(r["Description"].split())]
if len(out) < 800:
    sys.exit(f"only {len(out)} weaknesses in {name}: not the whole list, nothing written")
dest = Path(__file__).resolve().parents[2] / "services/api/app/data/cwe.json"
dest.write_text(json.dumps(dict(sorted(out.items(), key=lambda x: int(x[0][4:]))), ensure_ascii=False, separators=(",", ":")) + "\n")
print(f"{len(out)} weaknesses, {dest.stat().st_size // 1024} KB")
