#!/usr/bin/env python3
"""Genera la configuración de Sysmon del laboratorio a partir de sysmon-modular sin modificar.

Decisión: docs/adr/014-sysmon-registro-pwsh.md.

Entrada:  configs/windows/sysmon/sysmonconfig-15.21.xml (sysmon-modular, sha256 comprobado)
Salida:   configs/windows/sysmon/sysmonconfig-15.21-soc.xml (imprime su sha256)

Cambio único: añade pwsh.exe (PowerShell 7) al ProcessCreate onmatch="include" que ya existe en
el archivo original (RuleGroup groupRelation="or"), en dos formas:
  - Image condition="image" pwsh.exe: la ruta termina en pwsh.exe (sin renombrar).
  - OriginalFileName condition="is" pwsh.dll: el binario renombrado. Valor confirmado el 2026-12-08
    en un Sysmon EventID 1 real de LAPTOP con pwsh 7.7.0 (ADR-014, Validación).
Las exclusiones del original siguen ganando sobre este include (Microsoft Learn, Sysmon:
"exclude matches take precedence").

Uso (desde la raíz del repositorio):
    python -I scripts/generar-sysmon-soc.py
"""
import hashlib
import pathlib
import sys

RAIZ = pathlib.Path(__file__).resolve().parent.parent
ORIGEN = RAIZ / 'configs/windows/sysmon/sysmonconfig-15.21.xml'
DESTINO = RAIZ / 'configs/windows/sysmon/sysmonconfig-15.21-soc.xml'
SHA_ORIGEN = '64bec37ba849c5f2934a55d2a29e7ddfae46a30d56f7f2908d1f8a454898797e'

ANCLA = '      <ProcessCreate onmatch="include">\n'
BLOQUE = (
    '        <!--SOC-LAB (ADR-014): PowerShell 7 (pwsh). sysmon-modular registra powershell.exe y\n'
    '            powershell_ise.exe por OriginalFileName, pero no pwsh.-->\n'
    '        <Image condition="image" name="technique_id=T1059.001,technique_name=PowerShell">pwsh.exe</Image>\n'
    '        <OriginalFileName condition="is" name="technique_id=T1059.001,technique_name=PowerShell">pwsh.dll</OriginalFileName>\n'
)


def main():
    datos = ORIGEN.read_bytes()
    sha = hashlib.sha256(datos).hexdigest()
    if sha != SHA_ORIGEN:
        sys.exit(f'sha256 del original inesperado: {sha}')
    texto = datos.decode('utf-8')
    if texto.count(ANCLA) != 1:
        sys.exit(f'Se esperaba un único ProcessCreate include; hay {texto.count(ANCLA)}.')
    salida = texto.replace(ANCLA, ANCLA + BLOQUE, 1)
    DESTINO.write_bytes(salida.encode('utf-8'))
    print(f'{DESTINO.relative_to(RAIZ)}  sha256 {hashlib.sha256(salida.encode("utf-8")).hexdigest()}')


if __name__ == '__main__':
    main()
