"""
src/parser.py
Parses EVTX binary files to JSON records for the RAG corpus.
"""

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Generator, Dict, Any, Optional, Set

try:
    import Evtx.Evtx as evtx
    EVTX_AVAILABLE = True
except ImportError:
    EVTX_AVAILABLE = False


# ── XML → Dict ────────────────────────────────────────────

def _parse_xml(xml_str: str) -> Optional[Dict[str, Any]]:
    try:
        root = ET.fromstring(xml_str)
        ns   = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        rec  = {}

        sys = root.find('e:System', ns)
        if sys is not None:
            for tag, field in [
                ('e:EventID',      'EventID'),
                ('e:Computer',     'Computer'),
                ('e:Channel',      'Channel'),
            ]:
                el = sys.find(tag, ns)
                if el is not None and el.text:
                    rec[field] = int(el.text) if field == 'EventID' else el.text

            prov = sys.find('e:Provider', ns)
            if prov is not None:
                rec['Provider'] = prov.get('Name', '')

            tc = sys.find('e:TimeCreated', ns)
            if tc is not None:
                rec['TimeCreated'] = tc.get('SystemTime', '')

            lvl = sys.find('e:Level', ns)
            if lvl is not None:
                rec['Level'] = {1:'Critical',2:'Error',3:'Warning',
                                4:'Information',5:'Verbose'}.get(int(lvl.text or 4), 'Unknown')

        ed = root.find('e:EventData', ns)
        if ed is not None:
            for d in ed.findall('e:Data', ns):
                name  = d.get('Name', f'Field_{len(rec)}')
                value = (d.text or '').strip()
                if value and value.lower() not in ('null', '-', '%%null%%'):
                    rec[name] = value

        return rec if rec.get('EventID') else None
    except Exception:
        return None


def _to_text(rec: Dict[str, Any]) -> str:
    """Convert record to a single text string for embedding."""
    priority = ['EventID','Provider','Channel','Computer','TimeCreated','Level']
    parts = []
    for k in priority:
        if k in rec:
            parts.append(f"{k}: {rec[k]}")
    for k, v in rec.items():
        if k not in priority and not k.startswith('_'):
            parts.append(f"{k}: {v}")
    return " | ".join(parts)


# ── EVTX file parsing ─────────────────────────────────────

def parse_evtx_file(filepath: str) -> Generator[Dict[str, Any], None, None]:
    if not EVTX_AVAILABLE:
        raise ImportError("Run: pip install python-evtx==0.7.4")
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    with evtx.Evtx(str(path)) as log:
        for record in log.records():
            try:
                rec = _parse_xml(record.xml())
                if rec:
                    rec['_text']        = _to_text(rec)
                    rec['_source_file'] = path.name
                    yield rec
            except Exception:
                continue


def parse_evtx_to_jsonl(
    input_file: str,
    output_file: str,
    seen: Optional[Set[str]] = None,
) -> int:
    """Parse EVTX to JSONL with filtering and optional deduplication."""
    from config import DEDUP_LOGS
    from src.corpus import is_relevant_log, prepare_record, record_fingerprint
    count = 0
    filtered = 0
    deduped = 0
    dedup_seen = seen if seen is not None else set()
    out = Path(output_file)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, 'w', encoding='utf-8') as f:
        for rec in parse_evtx_file(input_file):
            rec = prepare_record(rec)
            if not is_relevant_log(rec):
                filtered += 1
                continue
            if DEDUP_LOGS:
                fp = record_fingerprint(rec)
                if fp in dedup_seen:
                    deduped += 1
                    continue
                dedup_seen.add(fp)
                rec["_fingerprint"] = fp
            f.write(json.dumps(rec, ensure_ascii=False) + '\n')
            count += 1
            if count % 500 == 0:
                print(f"  {count} records written...")
    if filtered or deduped:
        print(f"  Skipped: {filtered} irrelevant, {deduped} duplicates")
    return count


def load_jsonl(filepath: str) -> Generator[Dict[str, Any], None, None]:
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"Not found: {path}")
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


# ── Optional sample data (CLI --sample only; never used in retrieval) ──

_SAMPLE_LOGS = [
    {
        "EventID": 4624, "Provider": "Microsoft-Windows-Security-Auditing",
        "Channel": "Security", "Computer": "WORKSTATION-01",
        "TimeCreated": "2024-01-15T09:23:45Z", "Level": "Information",
        "TargetUserName": "john.doe", "TargetDomainName": "CORP",
        "LogonType": "2", "IpAddress": "127.0.0.1",
        "ProcessName": "C:\\Windows\\System32\\winlogon.exe",
    },
    {
        "EventID": 4625, "Provider": "Microsoft-Windows-Security-Auditing",
        "Channel": "Security", "Computer": "DC-01",
        "TimeCreated": "2024-01-15T09:25:10Z", "Level": "Information",
        "TargetUserName": "Administrator", "TargetDomainName": "CORP",
        "LogonType": "3", "IpAddress": "10.0.0.99",
        "FailureReason": "Unknown user name or bad password",
        "Status": "0xC000006D", "SubStatus": "0xC000006A",
    },
    {
        "EventID": 4688, "Provider": "Microsoft-Windows-Security-Auditing",
        "Channel": "Security", "Computer": "WORKSTATION-01",
        "TimeCreated": "2024-01-15T09:30:00Z", "Level": "Information",
        "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c powershell -WindowStyle Hidden -enc JABjAGwAaQBlAG4AdA==",
        "SubjectUserName": "john.doe",
        "ParentProcessName": "C:\\Windows\\explorer.exe",
    },
    {
        "EventID": 4698, "Provider": "Microsoft-Windows-Security-Auditing",
        "Channel": "Security", "Computer": "WORKSTATION-01",
        "TimeCreated": "2024-01-15T10:00:00Z", "Level": "Information",
        "TaskName": "\\Microsoft\\Windows\\UpdateAgent",
        "TaskContent": "<Actions><Exec><Command>powershell.exe</Command>"
                       "<Arguments>-WindowStyle Hidden -enc JABj...</Arguments></Exec></Actions>",
        "SubjectUserName": "john.doe",
    },
    {
        "EventID": 7045, "Provider": "Service Control Manager",
        "Channel": "System", "Computer": "WORKSTATION-01",
        "TimeCreated": "2024-01-15T10:05:00Z", "Level": "Information",
        "ServiceName": "WindowsUpdateSvc32",
        "ImagePath": "C:\\Users\\john.doe\\AppData\\Local\\Temp\\svchost32.exe",
        "ServiceType": "user mode service", "StartType": "auto start",
        "AccountName": "LocalSystem",
    },
    {
        "EventID": 4720, "Provider": "Microsoft-Windows-Security-Auditing",
        "Channel": "Security", "Computer": "DC-01",
        "TimeCreated": "2024-01-15T10:10:00Z", "Level": "Information",
        "TargetUserName": "backup_admin", "TargetDomainName": "CORP",
        "SubjectUserName": "john.doe", "SubjectDomainName": "CORP",
    },
    {
        "EventID": 1102, "Provider": "Microsoft-Windows-Eventlog",
        "Channel": "Security", "Computer": "WORKSTATION-01",
        "TimeCreated": "2024-01-15T10:15:00Z", "Level": "Information",
        "SubjectUserName": "john.doe", "SubjectDomainName": "CORP",
    },
    {
        "EventID": 4663, "Provider": "Microsoft-Windows-Security-Auditing",
        "Channel": "Security", "Computer": "FILE-SERVER-01",
        "TimeCreated": "2024-01-15T10:20:00Z", "Level": "Information",
        "ObjectName": "C:\\Shares\\Finance\\Q4_2023_Report.xlsx",
        "AccessMask": "0x2", "SubjectUserName": "john.doe",
        "ProcessName": "C:\\Windows\\System32\\xcopy.exe",
    },
]


def get_sample_logs():
    for log in _SAMPLE_LOGS:
        rec = log.copy()
        rec['_text']        = _to_text(log)
        rec['_source_file'] = 'sample_data'
        yield rec
