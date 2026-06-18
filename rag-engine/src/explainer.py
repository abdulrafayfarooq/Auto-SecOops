"""
src/explainer.py
Plain-English log explainer for SIEM integration.

Converts raw classification output into a human-readable explanation
that non-technical users (and SIEM dashboards) can understand.
"""

import re
from typing import Dict, Any, Optional


# ── Severity plain-English ────────────────────────────────

_SEVERITY_TEXT = {
    'CRITICAL': {
        'emoji':   '🚨',
        'heading': 'Critical Threat — Immediate Action Required',
        'summary': 'A serious attack is actively happening or has happened on this system. Do not ignore this.',
        'urgency': 'Act within minutes.',
        'color':   '#dc2626',
    },
    'HIGH': {
        'emoji':   '⚠️',
        'heading': 'High Risk — Investigate Immediately',
        'summary': 'Highly suspicious activity detected. This could be an ongoing attack or a serious misconfiguration.',
        'urgency': 'Act within 1 hour.',
        'color':   '#ea580c',
    },
    'MEDIUM': {
        'emoji':   '👁️',
        'heading': 'Medium Risk — Review Today',
        'summary': 'Unusual activity that could indicate an early-stage attack or policy violation.',
        'urgency': 'Review by end of day.',
        'color':   '#ca8a04',
    },
    'LOW': {
        'emoji':   '✅',
        'heading': 'Low Risk — Normal Activity',
        'summary': 'This appears to be routine system or user activity. No immediate action needed.',
        'urgency': 'No action required.',
        'color':   '#16a34a',
    },
}

# ── MITRE tactic plain descriptions ──────────────────────

_TACTIC_PLAIN = {
    'Initial Access':          'The attacker is trying to break into your network.',
    'Execution':               'Malicious code is being run on the system.',
    'Persistence':             'The attacker is trying to stay in your system even after a reboot.',
    'Privilege Escalation':    'The attacker is trying to gain admin/root level access.',
    'Defense Evasion':         'The attacker is trying to hide their activity from security tools.',
    'Credential Access':       'The attacker is trying to steal usernames and passwords.',
    'Discovery':               'The attacker is scanning and mapping your network/systems.',
    'Lateral Movement':        'The attacker is moving from one machine to another inside your network.',
    'Collection':              'The attacker is gathering files or data to steal.',
    'Command and Control':     "The attacker's malware is communicating back to them remotely.",
    'Exfiltration':            'The attacker is stealing data out of your network.',
    'Impact':                  'The attacker is trying to damage, destroy, or disrupt your systems.',
    'Reconnaissance':          'The attacker is spying on your organization before attacking.',
    'Resource Development':    'The attacker is setting up tools and infrastructure for the attack.',
}

# ── EventID plain descriptions ────────────────────────────

_EVENT_PLAIN = {
    '1':    'A new program was launched on the system (Sysmon)',
    '3':    'A network connection was made from this computer (Sysmon)',
    '11':   'A new file was created on the system (Sysmon)',
    '13':   'A Windows registry key was modified (Sysmon)',
    '22':   'A DNS lookup (website/domain query) was made (Sysmon)',
    '19':   'Windows Update installed a patch',
    '1102': 'The Security event log was cleared',
    '4624': 'A user successfully logged on',
    '4625': 'A user failed to log on (wrong password or locked account)',
    '4663': 'A file or folder was accessed',
    '4688': 'A new process (program) was started',
    '4698': 'A scheduled task was created',
    '4720': 'A new user account was created',
    '4732': 'A user was added to a privileged group',
    '6416': 'A new USB or removable device was plugged in',
    '7045': 'A new Windows service was installed',
    '11707': 'Software was installed on the system',
}


def _parse_source_info(log_text: str) -> Dict[str, str]:
    """Extract source metadata from the log text."""
    info = {}

    # Source file / system
    m = re.search(r'source:\s*([^\s|]+)', log_text, re.I)
    if m:
        info['source_file'] = m.group(1).strip()

    # Hostname / Computer
    m = re.search(r'(?:Hostname|Computer|WorkstationName)[:\s]+([^\s|]+)', log_text, re.I)
    if m:
        info['hostname'] = m.group(1).strip()

    # Username
    m = re.search(r'(?:TargetUserName|SubjectUserName|User)[:\s]+([^\s|]+)', log_text, re.I)
    if m:
        info['username'] = m.group(1).strip()

    # IP Address
    m = re.search(r'(?:IpAddress|SourceNetworkAddress|DestinationIp)[:\s]+([\d\.]+)', log_text, re.I)
    if m:
        info['ip_address'] = m.group(1).strip()

    # Timestamp
    m = re.search(r'(?:timestamp|TimeCreated|UtcTime)[:\s]+([\d\-T:\.Z ]+)', log_text, re.I)
    if m:
        info['timestamp'] = m.group(1).strip()[:30]

    # Channel
    m = re.search(r'Channel[:\s]+([^\s|]+)', log_text, re.I)
    if m:
        info['channel'] = m.group(1).strip()

    # EventID
    m = re.search(r'EventID[:\s]+(\d+)', log_text, re.I)
    if m:
        info['event_id'] = m.group(1).strip()

    # Process / Image
    m = re.search(r'(?:Image|CommandLine|NewProcessName)[:\s]+([^\|]+?)(?:\s*\||\s*$)', log_text, re.I)
    if m:
        val = m.group(1).strip()
        if len(val) < 200:
            info['process'] = val

    return info


def build_explanation(
    log_text: str,
    classification: Dict[str, Any],
    retrieved_count: int = 0,
    relevance_score: float = 0.0,
) -> Dict[str, Any]:
    """
    Build a full plain-English explanation of a classified log.
    Returns a structured dict suitable for SIEM API responses.
    """
    sev    = (classification.get('severity') or 'LOW').upper()
    sev_info = _SEVERITY_TEXT.get(sev, _SEVERITY_TEXT['LOW'])
    tactic   = classification.get('mitre_tactic')
    tid      = classification.get('mitre_technique_id')
    technique = classification.get('mitre_technique')
    eid      = str(classification.get('event_id') or '')
    is_sus   = bool(classification.get('is_suspicious'))
    conf     = classification.get('confidence', 0.5)
    activity = classification.get('activity_type') or ''
    just     = classification.get('justification') or ''
    action   = classification.get('recommended_action') or ''
    desc     = classification.get('event_description') or ''

    # Source metadata
    source = _parse_source_info(log_text)

    # What this event means (human readable)
    event_meaning = _EVENT_PLAIN.get(eid, desc or 'A system event occurred.')

    # Tactic plain explanation
    tactic_plain = _TACTIC_PLAIN.get(tactic, '') if tactic else ''

    # Build narrative — the core "story" of what happened
    narrative = _build_narrative(
        sev, tactic, technique, tid, eid,
        activity, just, source, tactic_plain, is_sus
    )

    # Where did this log come from
    origin = _build_origin(source, log_text)

    # Confidence label
    conf_pct = round((conf or 0) * 100)
    conf_label = (
        'Very High' if conf_pct >= 90 else
        'High'      if conf_pct >= 70 else
        'Medium'    if conf_pct >= 50 else
        'Low'       if conf_pct >= 30 else
        'Very Low'
    )

    return {
        # ── Top-level verdict ───────────────────────────
        'verdict': {
            'severity':       sev,
            'severity_emoji': sev_info['emoji'],
            'heading':        sev_info['heading'],
            'summary':        sev_info['summary'],
            'urgency':        sev_info['urgency'],
            'is_suspicious':  is_sus,
            'activity_type':  activity or ('Suspicious Activity' if is_sus else 'Normal Activity'),
            'confidence_pct': conf_pct,
            'confidence_label': conf_label,
            'color':          sev_info['color'],
        },

        # ── What happened (plain English) ───────────────
        'explanation': {
            'what_happened':    narrative,
            'event_meaning':    event_meaning,
            'where_it_came_from': origin,
            'evidence':         _clean_justification(just),
        },

        # ── MITRE ATT&CK mapping ─────────────────────────
        'mitre': {
            'tactic':          tactic,
            'tactic_plain':    tactic_plain or None,
            'technique':       technique,
            'technique_id':    tid,
            'technique_url':   f'https://attack.mitre.org/techniques/{tid.replace(".", "/")}' if tid else None,
        } if tactic else None,

        # ── Source metadata ──────────────────────────────
        'source': {
            'event_id':    eid or None,
            'hostname':    source.get('hostname'),
            'username':    source.get('username'),
            'ip_address':  source.get('ip_address'),
            'timestamp':   source.get('timestamp'),
            'channel':     source.get('channel'),
            'source_file': source.get('source_file'),
            'process':     source.get('process'),
        },

        # ── Recommended action ───────────────────────────
        'action': {
            'steps':    action,
            'priority': sev,
        },

        # ── RAG context info ─────────────────────────────
        'rag_context': {
            'similar_logs_found': retrieved_count,
            'best_match_score':   round(relevance_score * 100) if relevance_score else 0,
            'match_label':        (
                'Strong match in knowledge base'  if relevance_score >= 0.75 else
                'Moderate match in knowledge base' if relevance_score >= 0.50 else
                'Weak match — classified by rules' if relevance_score >= 0.25 else
                'No similar logs found — rule engine used'
            ),
        },
    }


def _build_narrative(sev, tactic, technique, tid, eid,
                     activity, justification, source, tactic_plain, is_sus) -> str:
    """Build the main plain-English story of the log."""
    parts = []

    host = source.get('hostname', 'an unknown system')
    user = source.get('username')
    ip   = source.get('ip_address')

    if activity:
        parts.append(f"**{activity}** was detected")
        if host and host != 'an unknown system':
            parts.append(f"on **{host}**")
        if user:
            parts.append(f"by user **{user}**")
        if ip:
            parts.append(f"from IP **{ip}**")
        parts.append('.')
    elif eid:
        event_desc = _EVENT_PLAIN.get(eid, f'Event {eid} occurred')
        parts.append(event_desc)
        if host and host != 'an unknown system':
            parts.append(f"on **{host}**")
        parts.append('.')

    if tactic and tactic_plain:
        parts.append(f"\n\nThis matches the **{tactic}** tactic in MITRE ATT&CK — meaning: _{tactic_plain}_")

    if technique and tid:
        parts.append(f"Specific technique: **{technique}** (`{tid}`).")

    if is_sus and justification:
        clean = _clean_justification(justification)
        if clean:
            parts.append(f"\n\nKey evidence: {clean}")

    if not parts:
        if is_sus:
            return 'Suspicious activity was detected on this system. Review the evidence below.'
        else:
            return 'This appears to be normal system activity. No threat detected.'

    return ' '.join(parts)


def _build_origin(source: Dict[str, str], log_text: str) -> str:
    """Explain where this log came from."""
    parts = []

    channel  = source.get('channel')
    src_file = source.get('source_file', '')
    host     = source.get('hostname')
    ts       = source.get('timestamp')

    if 'sysmon' in src_file.lower() or channel == 'Sysmon':
        parts.append('This log came from **Sysmon** (Microsoft System Monitor), which tracks detailed process, network, and file activity.')
    elif channel == 'Security':
        parts.append('This log came from the **Windows Security** event log, which records authentication and access control events.')
    elif channel == 'System':
        parts.append('This log came from the **Windows System** event log, which records OS-level events like service installs and updates.')
    elif channel == 'Application':
        parts.append('This log came from the **Windows Application** event log, which records software/application events.')
    elif src_file:
        parts.append(f'This log came from **{src_file}**.')
    else:
        parts.append('This log came from a Windows event source.')

    if host:
        parts.append(f'It was recorded on host **{host}**.')
    if ts:
        parts.append(f'Timestamp: `{ts}`.')

    return ' '.join(parts)


def _clean_justification(just: str) -> str:
    """Remove rule-engine tags and clean up justification text."""
    if not just:
        return ''
    # Remove [RULE] tags
    just = re.sub(r'\s*\|\s*\[RULE\][^|]*', '', just)
    just = re.sub(r'^\[RULE\][^|]*\|?\s*', '', just)
    return just.strip(' |')
