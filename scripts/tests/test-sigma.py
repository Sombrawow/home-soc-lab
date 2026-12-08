#!/usr/bin/env python3
"""Tests the rules in detections/sigma/ against the real events in the F6 evidence.

Each Sigma rule is converted to SQL with pySigma's sqlite backend and run over each
event, which is loaded into a SQLite table. The result is compared with what the equivalent Wazuh rule did:
the Sigma rule must fire on exactly the events whose alert came from that Wazuh rule, and on
no other event in all the F6 evidence (including the official alerts from the negative controls).
Synthetic cases are also tested (those of the Sysmon tree simulator and some of its own).

Requirements (in a virtual environment, outside the repository):
    python -m venv venv-sigma
    venv-sigma/Scripts/python -m pip install sigma-cli      # tested with sigma-cli 4.1.2, pySigma 2.4.0
    venv-sigma/Scripts/sigma plugin install sqlite
Usage, from the repository root:
    venv-sigma/Scripts/python -I scripts/tests/test-sigma.py

Data representation: Wazuh's eventchannel decoder escapes Windows values
(each \\ arrives as \\\\ and each " as \\"); that escaping is undone here to evaluate the original
Windows value, which is what Sigma assumes. Wazuh field names
(win.eventdata.commandLine) are mapped to Sigma's (CommandLine). Linux lines are
evaluated as full text (field raw = full_log).
"""
import glob
import importlib.util
import json
import os
import re
import sqlite3
import sys

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

sys.stdout.reconfigure(encoding='utf-8')
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
COLUMNS = ['EventID', 'Provider_Name', 'Channel', 'Image', 'OriginalFileName', 'CommandLine',
           'ParentImage', 'Path', 'raw']

# Declared differences between the Wazuh rule and its Sigma equivalent (Wazuh alert -> expected Sigma).
EVIDENCE_EXCEPTIONS = {
    # 104 from the 1st test: 100951 v1 did not fire because official rule 63104 took the event
    # (evaluation order, see the header of 100951). Sigma does not have that problem.
    '63104': '100951',
    # powershell -e with a PowerShell parent: in Wazuh, official rule 92057 takes it (earlier sibling,
    # level 12) and 100960 is not evaluated (header of 100960, ADR-011). Sigma has no precedence.
    '92057': '100960',
}


def unescape(v):
    return re.sub(r'\\(.)', r'\1', v) if isinstance(v, str) else v


def capitalize(k):
    return k[:1].upper() + k[1:]


def alerts_in(obj):
    if isinstance(obj, dict):
        if 'rule' in obj and ('data' in obj or 'full_log' in obj):
            yield obj
        else:
            for v in obj.values():
                yield from alerts_in(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from alerts_in(v)


def event_from_alert(a):
    ev = {}
    win = a.get('data', {}).get('win')
    if win:
        for k, v in win.get('eventdata', {}).items():
            ev[capitalize(k)] = unescape(v)
        s = win.get('system', {})
        if 'eventID' in s:
            ev['EventID'] = int(s['eventID'])
        if 'providerName' in s:
            ev['Provider_Name'] = s['providerName']
        if 'channel' in s:
            ev['Channel'] = s['channel']
    if 'full_log' in a:
        ev['raw'] = a['full_log']
    return ev


def load_simulator():
    path = os.path.join(REPO, 'scripts', 'tests', 'simulate-sysmon-tree.py')
    spec = importlib.util.spec_from_file_location('simulator', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.CASE_SETS


def synthetic_cases():
    """(name, event, expected Wazuh id or None). Paths with a single backslash (original value)."""
    cases = []
    sets = load_simulator()
    # In Wazuh the official rule (earlier sibling) takes the event; Sigma has no precedence.
    precedence = {'92075': '100980', '92016': '100980'}
    for key in ('t1087', 't1105'):
        for name, changes, expected in sets[key]['cases']:
            ev = dict(sets[key]['base'], **changes)
            ev = {capitalize(k): v for k, v in ev.items()}
            cases.append((f'{key}: {name}', ev, precedence.get(expected, expected)))
    w = 'C:\\Windows\\System32\\'
    cases += [
        ('evasion: fake wazuh-agent.exe in Users\\Public (Wazuh 100970 v1 did not alert)',
         dict(OriginalFileName='net.exe', CommandLine='net user',
              ParentImage='C:\\Users\\Public\\ossec-agent\\wazuh-agent.exe'), '100970'),
        ('FP Wazuh agent, real path', dict(OriginalFileName='net.exe', CommandLine='net.exe user',
         ParentImage='C:\\Program Files (x86)\\ossec-agent\\wazuh-agent.exe'), None),
        ('wevtutil clear-log', dict(OriginalFileName='wevtutil.exe', CommandLine='wevtutil.exe clear-log Security'), '100950'),
        ('wevtutil el (list, negative)', dict(OriginalFileName='wevtutil.exe', CommandLine='wevtutil el'), None),
        ('wevtutil qe with "cl" in the query (negative)', dict(OriginalFileName='wevtutil.exe', CommandLine='wevtutil qe System /q:cl'), None),
        ('pwsh Clear-EventLog', dict(OriginalFileName='pwsh.dll', CommandLine='pwsh -c Clear-EventLog -LogName System'), '100952'),
        ('Get-EventLog (negative)', dict(OriginalFileName='PowerShell.EXE', CommandLine='powershell Get-EventLog -List'), None),
        ('powershell -enc', dict(OriginalFileName='PowerShell.EXE', CommandLine='powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AA=='), '100960'),
        ('powershell -EncodedCommand quoted', dict(OriginalFileName='PowerShell.EXE', CommandLine='"powershell.exe" -EncodedCommand "JABhAD0AMQA="'), '100960'),
        ('powershell /e: with a colon', dict(OriginalFileName='PowerShell.EXE', CommandLine='powershell /e:JABhAD0AMQA='), '100960'),
        ('powershell -ExecutionPolicy Bypass (negative)', dict(OriginalFileName='PowerShell.EXE', CommandLine='powershell -ExecutionPolicy Bypass -File x.ps1'), None),
        ('powershell -enc short (negative)', dict(OriginalFileName='PowerShell.EXE', CommandLine='powershell -enc abc'), None),
        ('cmd with -enc (another binary, negative)', dict(OriginalFileName='Cmd.Exe', CommandLine='cmd /c echo -enc SQBFAFgAIAAoAE4AZQB3AA=='), None),
        ('EventLog 1104 (another ID, negative)', dict(EventID=1104, Provider_Name='Microsoft-Windows-Eventlog'), None),
        ('104 from another provider (negative)', dict(EventID=104, Provider_Name='Other-Provider'), None),
        ('Defender 1116 with certutil -ping (public FP, negative)',
         dict(EventID=1116, Path='CmdLine:_' + w + 'certutil.exe -ping -kerberos'), None),
        ('Defender 1117 (action) with urlcache (negative: 1116 only)',
         dict(EventID=1117, Path='CmdLine:_' + w + 'certutil.exe -urlcache -f http://x.example/a a'), None),
        ('useradd with shell /bin/sh', dict(raw='useradd[1]: new user: name=x, UID=1001, GID=1001, home=/home/x, shell=/bin/sh, from=none'), '100930'),
        ('useradd with /bin/false (negative)', dict(raw='useradd[1]: new user: name=x, UID=1001, GID=1001, home=/home/x, shell=/bin/false, from=none'), None),
        ('groupadd (negative)', dict(raw='groupadd[1]: new group: name=x, GID=1001'), None),
    ]
    return cases


def main():
    paths = sorted(glob.glob(os.path.join(REPO, 'detections', 'sigma', '**', '*.yml'), recursive=True))
    backend = sqliteBackend(fulltext_field='raw', collate_nocase=True)
    rules = []
    for r in paths:
        text = open(r, encoding='utf-8').read()
        wazuh = re.search(r'Wazuh rule (\d{6})', text).group(1)
        sql = backend.convert(SigmaCollection.from_yaml(text))[0]
        rules.append((os.path.relpath(r, REPO), wazuh, sql))
    print(f'{len(rules)} Sigma rules converted to SQL')

    con = sqlite3.connect(':memory:')
    con.create_function('REGEXP', 2, lambda pattern, value: value is not None and re.search(pattern, value) is not None)
    con.execute('CREATE TABLE logs (' + ', '.join(f'{c} TEXT COLLATE NOCASE' for c in COLUMNS) + ')')

    def fired(ev):
        con.execute('DELETE FROM logs')
        con.execute(f'INSERT INTO logs ({", ".join(COLUMNS)}) VALUES ({", ".join("?" * len(COLUMNS))})',
                    [ev.get(c) for c in COLUMNS])
        return {w for _, w, sql in rules if con.execute(sql).fetchone()}

    failures = 0
    per_rule = {w: 0 for _, w, _ in rules}
    print('\n== Real events from evidence/f6-*.json (each event against the', len(rules), 'rules)')
    total = 0
    for f in sorted(glob.glob(os.path.join(REPO, 'evidence', 'f6-*.json'))):
        for a in alerts_in(json.load(open(f, encoding='utf-8'))):
            total += 1
            rid = a['rule']['id']
            expected = {EVIDENCE_EXCEPTIONS.get(rid, rid)} & set(per_rule)
            got = fired(event_from_alert(a))
            for w in got:
                per_rule[w] += 1
            if got != expected:
                failures += 1
                print(f'FAIL {os.path.basename(f)} alert {rid}: Sigma {sorted(got)} expected {sorted(expected)}')
    print(f'{total} events; Sigma hits per equivalent Wazuh rule: {per_rule}')

    print('\n== Synthetic cases')
    cases = synthetic_cases()
    ok = 0
    for name, ev, expected in cases:
        expected = {expected} if expected else set()
        got = fired(ev)
        if got == expected:
            ok += 1
        else:
            failures += 1
            print(f'FAIL {name}: Sigma {sorted(got)} expected {sorted(expected)}')
    print(f'{ok}/{len(cases)} synthetic cases correct')
    no_real_hit = sorted(w for w, n in per_rule.items() if n == 0)
    print('\nRules with no hit on real events:', no_real_hit or 'none')
    print('RESULT:', 'OK' if not failures else f'{failures} FAILURES')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
