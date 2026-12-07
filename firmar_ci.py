"""Firmador de licencias para GitHub Actions (clave B).

Corre en el runner de GitHub (Linux), NO en tu PC: por eso no usa DPAPI. Toma la clave
privada B del entorno (secreto del repo, MCQA_SIGN_KEY_B = seed hex de 32 bytes) y firma
licencias.json con el MISMO formato (canon) que la app espera. El workflow hace el commit.

Debe producir bytes IDENTICOS a proteccion/licenciar.py (mcqa/licencia_remota.canon):
    mcqa-licencias/v1\n<emitido>\n<gracia_horas>\n<serial>:<caduca>\n<serial>:<caduca>...
con las licencias ordenadas por serial. Si cambias el canon en la app, cambialo aqui.

Uso (lo invoca el workflow):
    python firmar_ci.py set   --serial <ID> --dias 30
    python firmar_ci.py set   --serial <ID> --hasta 2027-06-30 --tz -4
    python firmar_ci.py quitar --serial <ID>
    python firmar_ci.py gracia --gracia-horas 6
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ENCABEZADO = "mcqa-licencias/v1"
GRACIA_DEF = 6
ARCHIVO_DEF = "licencias.json"


def canon(emitido: int, licencias: dict, gracia_horas: int) -> bytes:
    cuerpo = "\n".join(f"{s}:{int(c)}" for s, c in sorted(licencias.items()))
    return (f"{ENCABEZADO}\n{int(emitido)}\n{int(gracia_horas)}\n{cuerpo}").encode("utf-8")


def _clave() -> Ed25519PrivateKey:
    seed = (os.environ.get("MCQA_SIGN_KEY_B") or "").strip()
    if not seed:
        print("ERROR: falta el secreto MCQA_SIGN_KEY_B en el entorno.", file=sys.stderr)
        sys.exit(2)
    try:
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
    except ValueError:
        print("ERROR: MCQA_SIGN_KEY_B no es un seed hex de 32 bytes (64 hex).", file=sys.stderr)
        sys.exit(2)


def _cargar(f: Path) -> dict:
    if f.exists():
        return json.loads(f.read_text(encoding="utf-8"))
    return {"emitido": 0, "gracia_horas": GRACIA_DEF, "licencias": {}, "firma": ""}


def _fecha(c) -> str:
    return dt.datetime.fromtimestamp(int(c), tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _caduca(dias, hasta, tz) -> int:
    if hasta:
        s = hasta.strip().replace("T", " ")
        fmt = "%Y-%m-%d %H:%M" if " " in s else "%Y-%m-%d"
        base = dt.datetime.strptime(s, fmt).replace(
            tzinfo=dt.timezone(dt.timedelta(hours=float(tz))))
        return int(base.timestamp())
    d = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=int(dias or 30))
    return int(d.timestamp())


def main():
    ap = argparse.ArgumentParser(description="Firma licencias.json en CI con la clave B.")
    ap.add_argument("accion", choices=["set", "quitar", "gracia", "listar"])
    ap.add_argument("--serial", help="identificador de la PC (serial de disco)")
    ap.add_argument("--dias", type=int, help="validez en dias desde hoy (set)")
    ap.add_argument("--hasta", help="caducidad fija AAAA-MM-DD[ HH:MM] (set)")
    ap.add_argument("--tz", type=float, default=-4.0, help="zona horaria de --hasta (Bolivia=-4)")
    ap.add_argument("--gracia-horas", type=int, dest="gracia_horas", default=None,
                    help="horas sin internet permitidas (0 = exige internet siempre)")
    ap.add_argument("--archivo", default=ARCHIVO_DEF)
    a = ap.parse_args()

    f = Path(a.archivo)
    d = _cargar(f)
    lic = {str(s): int(c) for s, c in dict(d.get("licencias", {})).items()}
    gracia_actual = int(d.get("gracia_horas", GRACIA_DEF))
    gracia = a.gracia_horas if a.gracia_horas is not None else gracia_actual
    ahora = int(time.time())

    if a.accion == "listar":
        print(f"emitido={d.get('emitido', 0)}  gracia={gracia_actual}h")
        for s, c in sorted(lic.items()):
            print(f"  {s} -> {_fecha(c)} ({'vigente' if c > ahora else 'CADUCADA'})")
        return

    if a.accion in ("set", "quitar") and not a.serial:
        print(f"ERROR: la accion {a.accion} necesita --serial", file=sys.stderr); sys.exit(2)

    if a.accion == "set":
        c = _caduca(a.dias, a.hasta, a.tz)
        lic[a.serial.strip()] = c
        print(f"Habilitado {a.serial.strip()} -> caduca {_fecha(c)}")
    elif a.accion == "quitar":
        if lic.pop(a.serial.strip(), None) is None:
            print(f"(El serial {a.serial.strip()} no estaba en la lista.)")
        else:
            print(f"Quitado {a.serial.strip()} (dejara de abrir al vencer la gracia offline).")
    elif a.accion == "gracia" and a.gracia_horas is None:
        print("ERROR: gracia necesita --gracia-horas N", file=sys.stderr); sys.exit(2)

    emitido = max(int(d.get("emitido", 0)) + 1, int(time.time()))
    gracia = max(0, int(gracia))
    lic = {str(s): int(c) for s, c in lic.items()}
    firma = _clave().sign(canon(emitido, lic, gracia)).hex()
    nd = {"emitido": emitido, "gracia_horas": gracia, "licencias": lic, "firma": firma}
    f.write_text(json.dumps(nd, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Firmado: version {emitido}, {len(lic)} PCs, gracia {gracia}h.")


if __name__ == "__main__":
    main()
