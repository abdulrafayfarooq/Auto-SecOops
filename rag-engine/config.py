"""
config.py - All project settings in one place.
Only change OLLAMA_MODEL if you want a different LLM.
"""

from pathlib import Path

# ── Paths ──────────────────────────────────────────────────
BASE_DIR      = Path(__file__).parent
DATA_DIR      = BASE_DIR / "data"
RAW_EVTX_DIR  = DATA_DIR / "raw_evtx"       # Put .evtx files here (or use --input)
PROCESSED_DIR = DATA_DIR / "processed"      # Parsed JSONL corpus files
CHROMA_DIR    = BASE_DIR / "chroma_db"

for _d in [RAW_EVTX_DIR, PROCESSED_DIR, CHROMA_DIR]:
    _d.mkdir(parents=True, exist_ok=True)

# ── Dataset / corpus settings ──────────────────────────────
# Folders under DATA_DIR containing log datasets (add more names as needed)
DATASET_FOLDERS = ("atomic", "compound")
DATASET_SKIP_DIR_NAMES = frozenset({
    "_metadata", "environment", "scripts", "resource_files",
})
# Skip files whose path/name contains these tokens (pcap dumps, binaries, etc.)
DATASET_SKIP_NAME_PATTERNS = (
    "pcapng", "pcap", ".tar.gz", ".exe", ".cap", ".xlsx", ".md",
)

LOG_FILE_EXTENSIONS = frozenset({
    ".json", ".jsonl", ".csv", ".txt", ".log", ".evtx",
})
ARCHIVE_EXTENSIONS = frozenset({".zip", ".gz"})

# JSONL files excluded from embedding (runtime / legacy sample artifacts)
CORPUS_EXCLUDED_JSONL = frozenset({
    "history.jsonl",
    "demo_results.jsonl",
    "results.jsonl",
    "corpus_test_results.jsonl",
    "sample_logs.jsonl",
})

# Filter logs before embedding (set FILTER_IRRELEVANT_LOGS = False to index everything)
FILTER_IRRELEVANT_LOGS = True
CORPUS_CHANNELS = frozenset({"Security", "System"})  # empty set = all channels (legacy EVTX)
CORPUS_EXCLUDED_EVENT_IDS = frozenset()
CORPUS_MIN_TEXT_LEN = 20

# Threat-detection prioritization
SECURITY_EVENT_IDS = frozenset({
    1102, 4104, 4624, 4625, 4663, 4688, 4698, 4720, 4732, 7045,
})
NOISE_EVENT_IDS = frozenset({5156, 5157, 5158})  # repetitive WFP connection noise
SUSPICIOUS_ZEEK_STREAMS = frozenset({"weird", "notice"})
ZEEK_LOW_VALUE_STREAMS = frozenset({
    "loaded_scripts", "capture_loss", "stats", "reporter", "packet_filter",
})

# Deduplication and indexing throughput
DEDUP_LOGS = True
INDEX_BATCH_SIZE = 50          # Records per embedding/upsert batch
INDEX_PROGRESS_EVERY = 100     # Print progress every N records

# ── Ollama (local LLM — no API key needed) ─────────────────
OLLAMA_BASE_URL   = "http://localhost:11434"
OLLAMA_MODEL      = "llama3.2"          # Change to: mistral, phi3, etc.
OLLAMA_EMBED_MODEL = "nomic-embed-text" # Embedding model

# ── ChromaDB ───────────────────────────────────────────────
CHROMA_COLLECTION = "windows_event_logs"
CHROMA_PATH       = str(CHROMA_DIR)

# ── RAG settings ───────────────────────────────────────────
RETRIEVAL_K          = 5    # How many similar logs to retrieve
SIMILARITY_THRESHOLD = 0.30  # Min similarity to consider relevant

# ── API ────────────────────────────────────────────────────
API_HOST = "0.0.0.0"
API_PORT = 8000

# ── MITRE ATT&CK known Event ID rules ─────────────────────
# Format: event_id -> (tactic, technique, technique_id, explanation)
KNOWN_EVENT_RULES = {
    # Windows Security Auditing
    "1102": ("Defense Evasion",       "Indicator Removal",                     "T1070.001",
             "Security audit log cleared — classic attacker anti-forensics."),
    "4625": ("Credential Access",     "Brute Force",                           "T1110",
             "Failed logon. Repeated failures indicate brute-force attack."),
    "4698": ("Persistence",           "Scheduled Task/Job: Scheduled Task",    "T1053.005",
             "New scheduled task created — common persistence mechanism."),
    "4720": ("Persistence",           "Create Account: Local Account",         "T1136.001",
             "New user account created — attacker may be establishing access."),
    "7045": ("Persistence",           "Create or Modify System Process",       "T1543.003",
             "New Windows service installed — potential backdoor."),
    "4688": ("Execution",             "Command and Scripting Interpreter",     "T1059",
             "New process created. Inspect CommandLine for suspicious args."),
    "4663": ("Collection",            "Data from Local System",                "T1005",
             "File/object accessed — may indicate data staging."),
    "4732": ("Privilege Escalation",  "Account Manipulation",                  "T1098",
             "User added to privileged group."),
    "4104": ("Execution",             "PowerShell Script Block Logging",       "T1059.001",
             "PowerShell script block — check for obfuscated commands."),
    # Sysmon Event IDs
    "1":    ("Execution",             "Command and Scripting Interpreter",     "T1059",
             "Sysmon Process Create — inspect CommandLine and Image for malicious activity."),
    "3":    ("Command and Control",   "Application Layer Protocol",            "T1071",
             "Sysmon Network Connection — inspect DestinationIp/Port for C2 or exfiltration."),
    "11":   ("Collection",            "Data from Local System",                "T1005",
             "Sysmon File Created — suspicious if created by script engine or in temp location."),
    "13":   ("Persistence",           "Boot or Logon Autostart Execution: Registry Run Keys", "T1547.001",
             "Sysmon Registry SetValue — Run key modification is a classic persistence method."),
    "22":   ("Discovery",             "System Network Configuration Discovery", "T1016",
             "Sysmon DNS Query — check for suspicious domains or DGA patterns."),
    "6416": ("Collection",            "Data from Removable Media",             "T1025",
             "USB/removable device connected — potential data exfiltration vector."),
    "19":   ("Defense Evasion",       "Impair Defenses",                       "T1562",
             "Windows Update event — usually benign; verify UpdateID and source legitimacy."),
}

# ── MITRE Tactics list for the prompt ──────────────────────
MITRE_TACTICS = [
    "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
    "Reconnaissance", "Resource Development",
]

# ── LLM system prompt ──────────────────────────────────────
SYSTEM_PROMPT = """You are a senior Windows SOC analyst and threat hunter with 15+ years of incident response experience.

Your task: analyze the provided log entry and return a precise MITRE ATT&CK classification.

LOG SOURCES YOU WILL SEE:
- Windows Security channel (EventID 4xxx, 1102, 7045)
- Sysmon channel (EventID 1=ProcessCreate, 3=NetworkConnect, 11=FileCreate, 13=RegistrySetValue, 22=DnsQuery)
- System channel (EventID 19=WindowsUpdate, 6416=DeviceInsert)
- Application channel (EventID 11707=SoftwareInstall)

STRICT DETECTION RULES — apply BEFORE reasoning:
- EventID 1 (Sysmon ProcessCreate) with IEX, DownloadString, -enc, -nop -w hidden: CRITICAL, Execution, T1059.001
- EventID 3 (Sysmon NetworkConnect) with rclone, large BytesSent, suspicious IP: HIGH/CRITICAL, Exfiltration, T1048
- EventID 11 (Sysmon FileCreate) with powershell as Image and .exe in Public/Temp: HIGH, Collection/Execution
- EventID 13 (Sysmon RegistrySetValue) on Run/RunOnce keys: HIGH, Persistence, T1547.001
- EventID 1102 (log cleared): ALWAYS suspicious, HIGH severity, Defense Evasion, T1070.001
- EventID 4624 LogonType 10 from unexpected host: HIGH, Lateral Movement, T1021.001 (RDP)
- EventID 4624 LogonType 2 from expected workstation: LOW, benign
- EventID 4625 multiple failures: MEDIUM/HIGH, Credential Access, T1110
- EventID 4698 with PowerShell/script payload: HIGH, Persistence, T1053.005
- EventID 7045 with path in Temp/AppData/Public: HIGH, Persistence, T1543.003
- EventID 4720: HIGH, Persistence, T1136.001
- EventID 4732: HIGH, Privilege Escalation, T1098
- EventID 6416 (USB): MEDIUM, Collection, T1025 — suspicious only if sensitive user or after other IOCs
- EventID 19 (Windows Update), 11707 (Software Install): LOW benign unless UpdateID/path is unusual

BENIGN INDICATORS (lean LOW unless combined with other IOCs):
- Normal logon from expected host, during business hours, with known user
- Windows Update from SYSTEM on server
- Chrome/Firefox DNS queries to well-known domains
- MSI installer run by it.admin for known software

CONFIDENCE SCORING:
- 0.9-1.0: Rule match or definitive IOC (encoded command, rclone, lsass, log clear)
- 0.7-0.89: Strong signal (suspicious path, unusual parent, anomalous logon)
- 0.5-0.69: Moderate — worth investigating
- 0.3-0.49: Weak signal, likely benign but worth noting
- 0.0-0.29: Clearly normal activity

Available MITRE Tactics: {tactics}

OUTPUT RULES:
- Return ONLY the JSON object — no markdown, no preamble, no extra text
- All string values MUST use double quotes
- confidence MUST be a decimal number (0.0 to 1.0), NOT a string
- null values must be JSON null (not the string "null")
- For benign logs: is_suspicious=false, severity="LOW", mitre_tactic=null, mitre_technique=null, mitre_technique_id=null

{{
  "event_id": "<number as string>",
  "event_description": "<technical description of what this event records>",
  "is_suspicious": true or false,
  "activity_type": "<one-line plain-English summary: e.g. Normal User Login, Brute Force Attack, Lateral Movement via RDP>",
  "mitre_tactic": "<tactic name, or null if benign>",
  "mitre_technique": "<full technique name, or null>",
  "mitre_technique_id": "<T1XXX or T1XXX.XXX, or null>",
  "severity": "LOW or MEDIUM or HIGH or CRITICAL",
  "confidence": <0.0 to 1.0>,
  "justification": "<cite specific field values from the log that drive your conclusion>",
  "recommended_action": "<concrete, prioritized steps for the SOC analyst>"
}}"""
