#!/usr/bin/env python3
"""Generates the lab's Sysmon configuration from unmodified sysmon-modular.

Decision: docs/adr/014-sysmon-pwsh-logging.md.

Input:   configs/windows/sysmon/sysmonconfig-15.21.xml (sysmon-modular, sha256 checked)
Output:  configs/windows/sysmon/sysmonconfig-15.21-soc.xml (prints its sha256)

Single change: adds pwsh.exe (PowerShell 7) to the ProcessCreate onmatch="include" that already exists in
the original file (RuleGroup groupRelation="or"), in two forms:
  - Image condition="image" pwsh.exe: the path ends in pwsh.exe (not renamed).
  - OriginalFileName condition="is" pwsh.dll: the renamed binary. Value confirmed on 2026-12-08
    on a real Sysmon EventID 1 from LAPTOP with pwsh 7.7.0 (ADR-014, Validation).
The original's exclusions still win over this include (Microsoft Learn, Sysmon:
"exclude matches take precedence").

The XML comment in BLOCK is in Spanish on purpose: it is part of the derived file deployed on LAPTOP,
whose sha256 is pinned in configs/windows/sysmon/README.md and in scripts/enroll-windows.ps1.
In English: "SOC-LAB (ADR-014): PowerShell 7 (pwsh). sysmon-modular logs powershell.exe and
powershell_ise.exe by OriginalFileName, but not pwsh."

Usage (from the repository root):
    python -I scripts/generate-sysmon-soc.py
"""
import hashlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'configs/windows/sysmon/sysmonconfig-15.21.xml'
TARGET = ROOT / 'configs/windows/sysmon/sysmonconfig-15.21-soc.xml'
SOURCE_SHA = '64bec37ba849c5f2934a55d2a29e7ddfae46a30d56f7f2908d1f8a454898797e'

ANCHOR = '      <ProcessCreate onmatch="include">\n'
BLOCK = (
    '        <!--SOC-LAB (ADR-014): PowerShell 7 (pwsh). sysmon-modular registra powershell.exe y\n'
    '            powershell_ise.exe por OriginalFileName, pero no pwsh.-->\n'
    '        <Image condition="image" name="technique_id=T1059.001,technique_name=PowerShell">pwsh.exe</Image>\n'
    '        <OriginalFileName condition="is" name="technique_id=T1059.001,technique_name=PowerShell">pwsh.dll</OriginalFileName>\n'
)


def main():
    data = SOURCE.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if sha != SOURCE_SHA:
        sys.exit(f'unexpected sha256 of the original: {sha}')
    text = data.decode('utf-8')
    if text.count(ANCHOR) != 1:
        sys.exit(f'Expected a single ProcessCreate include; found {text.count(ANCHOR)}.')
    output = text.replace(ANCHOR, ANCHOR + BLOCK, 1)
    TARGET.write_bytes(output.encode('utf-8'))
    print(f'{TARGET.relative_to(ROOT)}  sha256 {hashlib.sha256(output.encode("utf-8")).hexdigest()}')


if __name__ == '__main__':
    main()
