"""Regenera src/NetDontLie/oui.txt.gz (base de fabricantes por MAC).

Fuentes admitidas (se pueden mezclar):
  - CSV oficiales del registro IEEE: oui.csv (MA-L), mam.csv (MA-M), oui36.csv (MA-S)
    https://standards-oui.ieee.org/oui/oui.csv
    https://standards-oui.ieee.org/oui28/mam.csv
    https://standards-oui.ieee.org/oui36/oui36.csv
  - Fichero 'manuf' de Wireshark (texto: PREFIJO[/BITS]<TAB>Corto<TAB>Nombre largo)

Uso: python3 tools/update_oui.py oui.csv mam.csv oui36.csv
Formato de salida (UTF-8, comprimido): HEX<TAB>BITS<TAB>Fabricante   (HEX = prefijo de 6, 7 o 9 dígitos)
"""
import csv, gzip, re, sys

BITS_BY_REGISTRY = {"MA-L": 24, "MA-M": 28, "MA-S": 36}
out = {}


def add(hexs, bits, name):
    hexs = hexs.upper()[: bits // 4]
    name = " ".join(name.split())
    if bits in (24, 28, 36) and len(hexs) == bits // 4 and name and re.fullmatch(r"[0-9A-F]+", hexs):
        out[(hexs, bits)] = name


def read_ieee_csv(path):
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            bits = BITS_BY_REGISTRY.get((row.get("Registry") or "").strip())
            if bits:
                add((row.get("Assignment") or "").strip(), bits, row.get("Organization Name") or "")


def read_manuf(path):
    for line in open(path, encoding="utf-8", errors="replace"):
        if line.startswith("#") or not line.strip():
            continue
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 2:
            continue
        m = re.match(r"^([0-9A-Fa-f:]+?)(?:/(\d+))?$", parts[0].strip())
        if not m:
            continue
        name = (parts[2] if len(parts) > 2 and parts[2].strip() else parts[1]).strip()
        add(m.group(1).replace(":", ""), int(m.group(2) or 24), name)


if len(sys.argv) < 2:
    sys.exit(__doc__)
for p in sys.argv[1:]:
    with open(p, encoding="utf-8", errors="replace") as f:
        first = f.readline()
    (read_ieee_csv if first.startswith("Registry,") else read_manuf)(p)

lines = sorted(f"{h}\t{b}\t{n}" for (h, b), n in out.items())
data = ("\n".join(lines) + "\n").encode("utf-8")
with gzip.open("src/NetDontLie/oui.txt.gz", "wb", compresslevel=9) as f:
    f.write(data)
print(len(lines), "entradas,", len(data), "bytes sin comprimir")
