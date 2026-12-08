#!/usr/bin/env python3
"""Simulates down which branch of Wazuh's Sysmon EID 1 rule tree an event goes.

Usage:
    curl -sSLo 0800-sysmon_id_1.xml \
      https://raw.githubusercontent.com/wazuh/wazuh/v4.14.10/ruleset/rules/0800-sysmon_id_1.xml
    python3 scripts/tests/simulate-sysmon-tree.py 0800-sysmon_id_1.xml t1087
    python3 scripts/tests/simulate-sysmon-tree.py 0800-sysmon_id_1.xml t1105

What it models (an approximation; it does not replace the real test or wazuh-logtest):
  - analysisd tries a rule's children in load order and goes down the FIRST one that matches;
    custom rules are loaded after the official ones.
  - Children of 61603 (base of sysmon_event1): the rules with <if_group>sysmon_event1</if_group> and those
    that list 61603 in <if_sid>.
  - It only evaluates <field> (pcre2 with a leading (?i), or literal text) and the negate="yes" attribute.
    It ignores <match>, <regex>, frequency, lists and options. A PCRE2 expression that Python does not
    understand is treated as "does not match" and reported.
  - Each case is tested with paths using single and double backslashes: in the indexer, Windows
    fields arrive with every backslash doubled (checked on 2026-12-06).
Source for the evaluation order: behavior observed in this project (rules 100951 v1/v2 and
100960, see their headers) and https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
"""
import os
import re
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
ERRORS = set()


def read_rules(text):
    rules = []
    for r in re.finditer(r'<rule id="(\d+)" level="(\d+)"[^>]*>(.*?)</rule>', text, re.S):
        rid, lvl, body = r.groups()
        ifs = re.search(r'<if_sid>(.*?)</if_sid>', body)
        ifg = re.search(r'<if_group>(.*?)</if_group>', body)
        rules.append(dict(
            id=rid, lvl=int(lvl),
            ifs=[s.strip() for s in ifs.group(1).split(',')] if ifs else [],
            ifg=ifg.group(1).strip() if ifg else None,
            fields=re.findall(r'<field name="([^"]+)"([^>]*)>(.*?)</field>', body, re.S)))
    return rules


def matches(ev, name, attrs, value):
    data = ev.get(name.replace('win.eventdata.', ''), '')
    if 'pcre2' in attrs:
        flags = re.I if value.startswith('(?i)') else 0
        try:
            ok = re.search(value[4:] if flags else value, data, flags) is not None
        except re.error:
            ERRORS.add(value[:60])
            ok = False
    else:
        ok = value in data
    return (not ok) if 'negate="yes"' in attrs else ok


def descend(rules, ev, parent='61603', path=None):
    path = path or ['61603']
    for r in rules:
        is_child = (parent == '61603' and r['ifg'] == 'sysmon_event1') or parent in r['ifs']
        if is_child and all(matches(ev, *f) for f in r['fields']):
            return descend(rules, ev, r['id'], path + ['%s(L%d)' % (r['id'], r['lvl'])])
    return path


W = 'C:\\Windows\\System32\\'
PS = W + 'WindowsPowerShell\\v1.0\\powershell.exe'
CMD = W + 'cmd.exe'
URL = 'https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/LICENSE.txt'

CASE_SETS = {
    't1087': dict(
        file='detections/wazuh/t1087_t1033_account_discovery.xml',
        base=dict(image=W + 'net.exe', originalFileName='net.exe', commandLine='net  user',
                  parentImage=CMD, parentCommandLine='"' + CMD + '" '),
        cases=[
            ('net user, cmd', {}, '100970'),
            ('net user (full path)', dict(commandLine='"C:\\WINDOWS\\system32\\net.exe" user'), '100970'),
            ('net user, cmd /c', dict(parentCommandLine='cmd.exe /c net user'), '100970'),
            ('net user, powershell', dict(parentImage=PS), '100970'),
            ('net user Administrator', dict(commandLine='net  user Administrator'), '100970'),
            ('net localgroup "Users"', dict(commandLine='net  localgroup "Users"'), '100970'),
            ('net localgroup', dict(commandLine='net  localgroup'), '100970'),
            ('NET USER uppercase', dict(commandLine='NET USER'), '100970'),
            ('renamed net.exe', dict(image='C:\\tmp\\n.exe', commandLine='n.exe user'), '100970'),
            ('FP wazuh agent', dict(parentImage='C:\\Program Files (x86)\\ossec-agent\\wazuh-agent.exe'), None),
            ('FP wazuh agent (lowercase)', dict(parentImage='c:\\program files (x86)\\ossec-agent\\wazuh-agent.exe'), None),
            ('evasion: fake agent in Public', dict(parentImage='C:\\Users\\Public\\ossec-agent\\wazuh-agent.exe'), '100970'),
            ('evasion: fake agent on D:', dict(parentImage='D:\\Program Files (x86)\\ossec-agent\\wazuh-agent.exe'), '100970'),
            ('net user x /add', dict(commandLine='net  user x P4ss /add'), None),
            ('net user x /delete', dict(commandLine='net  user x /delete'), None),
            ('net user /domain', dict(commandLine='net  user /domain'), None),
            ('net start wazuh', dict(commandLine='net  start Wazuh'), None),
            ('net use', dict(commandLine='net  use \\\\srv\\c'), None),
            ('net view, cmd /c', dict(commandLine='net  view', parentCommandLine='cmd.exe /c net view'), None),
            ('net1 child of net', dict(image=W + 'net1.exe', originalFileName='net1.exe', commandLine=W + 'net1  user', parentImage=W + 'net.exe'), None),
            ('net1 child of net (WINDOWS\\system32)', dict(image=W + 'net1.exe', originalFileName='net1.exe', commandLine='net1  user', parentImage='C:\\WINDOWS\\system32\\net.exe'), None),
            ('net1 child of net (SysWOW64)', dict(image='C:\\Windows\\SysWOW64\\net1.exe', originalFileName='net1.exe', commandLine='net1  user', parentImage='C:\\Windows\\SysWOW64\\net.exe'), None),
            ('evasion: fake net.exe in Public launches net1', dict(image=W + 'net1.exe', originalFileName='net1.exe', commandLine='net1 user', parentImage='C:\\Users\\Public\\net.exe'), '100971'),
            ('evasion: fake net.exe under another System32 path', dict(image=W + 'net1.exe', originalFileName='net1.exe', commandLine='net1 user', parentImage='C:\\tmp\\Windows\\System32\\net.exe'), '100971'),
            ('net1 direct, cmd', dict(image=W + 'net1.exe', originalFileName='net1.exe', commandLine='net1 user'), '100971'),
            ('net1 direct, cmd /c', dict(image=W + 'net1.exe', originalFileName='net1.exe', commandLine='net1 localgroup', parentCommandLine='cmd /c net1 localgroup'), '100971'),
            ('net1 direct, powershell', dict(image=W + 'net1.exe', originalFileName='net1.exe', commandLine='"C:\\WINDOWS\\system32\\net1.exe" user', parentImage=PS), '100971'),
            ('whoami /all, cmd', dict(image=W + 'whoami.exe', originalFileName='whoami.exe', commandLine='whoami  /all'), '100972'),
            ('whoami, cmd /c', dict(image=W + 'whoami.exe', originalFileName='whoami.exe', commandLine='whoami', parentCommandLine='cmd.exe /c whoami'), '100972'),
            ('whoami /priv, powershell', dict(image=W + 'whoami.exe', originalFileName='whoami.exe', commandLine='"C:\\WINDOWS\\system32\\whoami.exe" /priv', parentImage=PS), '100972'),
            ('renamed whoami', dict(image='C:\\tmp\\w.exe', originalFileName='whoami.exe', commandLine='w.exe'), '100972'),
            ('Battle.net.exe (control)', dict(image='C:\\Games\\Battle.net.exe', originalFileName='Battle.net.exe', commandLine='"Battle.net.exe" --user x'), None),
        ]),
    't1105': dict(
        file='detections/wazuh/t1105_certutil_download.xml',
        base=dict(image=W + 'certutil.exe', originalFileName='CertUtil.exe',
                  commandLine='certutil  -urlcache -split -f ' + URL + ' Atomic-license.txt',
                  parentImage=CMD, parentCommandLine='"' + CMD + '" '),
        cases=[
            ('ART urlcache, cmd /c', dict(parentCommandLine='cmd /c certutil -urlcache -split -f ' + URL + ' Atomic-license.txt'), '100980'),
            ('urlcache, interactive cmd', {}, '100980'),
            ('urlcache, powershell', dict(parentImage=PS, commandLine='"C:\\WINDOWS\\system32\\certutil.exe" -urlcache -split -f ' + URL + ' a.txt'), '100980'),
            ('ART verifyctl, powershell', dict(parentImage=PS, commandLine='"C:\\WINDOWS\\system32\\certutil.exe" -verifyctl -split -f ' + URL), '100980'),
            ('/urlcache with slash', dict(commandLine='certutil /urlcache /f ' + URL + ' a.txt'), '100980'),
            ('quoted URL', dict(commandLine='certutil -urlcache -f "' + URL + '" a.ps1'), '100980'),
            ('UPPERCASE', dict(commandLine='CERTUTIL -URLCACHE -F HTTP://X.EXAMPLE/A.ZIP A.ZIP'), '100980'),
            ('wscript parent', dict(parentImage=W + 'wscript.exe', parentCommandLine='wscript x.vbs'), '100980'),
            ('wscript + copy in Temp', dict(image='C:\\Users\\u\\AppData\\Local\\Temp\\certutil.exe', parentImage=W + 'wscript.exe', parentCommandLine='wscript x.vbs'), '100980'),
            ('parent in Temp', dict(parentImage='C:\\Windows\\Temp\\x.exe', parentCommandLine='C:\\Windows\\Temp\\x.exe'), '100980'),
            ('.exe -> official 92075', dict(commandLine='certutil -urlcache -split -f http://x.example/a.exe a.exe'), '92075'),
            ('renamed -> official 92016', dict(image='C:\\tmp\\c.exe', commandLine='c.exe -urlcache -f ' + URL + ' a.txt'), '92016'),
            ('NEG -hashfile', dict(commandLine='certutil -hashfile a.iso SHA256'), None),
            ('NEG -urlcache * (list)', dict(commandLine='certutil -urlcache *'), None),
            ('NEG -decode', dict(commandLine='certutil -decode a.b64 a.txt'), None),
            ('NEG another binary with url', dict(image=W + 'curl.exe', originalFileName='curl.exe', commandLine='curl -urlcache ' + URL), None),
        ]),
}


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in CASE_SETS:
        sys.exit(__doc__)
    official = open(sys.argv[1], encoding='utf-8').read()
    case_set = CASE_SETS[sys.argv[2]]
    own = open(os.path.join(REPO, case_set['file']), encoding='utf-8').read()
    rules = read_rules(official) + read_rules(own)
    print('Rules loaded:', len(rules))
    failures = 0
    for mode, double in (('single backslash', False), ('double backslash (real data)', True)):
        print('==', mode)
        ok = 0
        for name, changes, expected in case_set['cases']:
            ev = dict(case_set['base'], **changes)
            if double:
                ev = {k: v.replace('\\', '\\\\') for k, v in ev.items()}
            path = descend(rules, ev)
            final = path[-1].split('(')[0]
            got = final if (final.startswith('1009') or final == expected) else None
            ok += got == expected
            print(('OK    ' if got == expected else 'FAIL  ') + f'{name:30s} -> ' + ' > '.join(path))
        print(f'{ok}/{len(case_set["cases"])}')
        failures += len(case_set['cases']) - ok
    if ERRORS:
        print('PCRE2 expressions not evaluable in Python (treated as non-matching):', ERRORS)
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
