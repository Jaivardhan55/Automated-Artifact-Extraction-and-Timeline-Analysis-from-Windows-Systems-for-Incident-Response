ARTIFACT_TYPES = ["evtx", "registry", "prefetch", "lnk", "shimcache", "browser_history", "usb_activity"]
SEVERITIES = ["low", "medium", "high", "critical"]

SUSPICIOUS_EXTENSIONS = {
    ".exe",
    ".dll",
    ".scr",
    ".ps1",
    ".vbs",
    ".js",
    ".hta",
    ".bat",
    ".cmd",
}

PERSISTENCE_KEYWORDS = [
    "\\run",
    "\\runonce",
    "\\services\\",
    "\\winlogon",
    "startup",
    "appcompatcache",
    "shimcache",
    "scheduled tasks",
]

EXECUTION_KEYWORDS = [
    "process_start",
    "execution",
    "prefetch_execution",
    "shimcache_execution",
    "download",
    "link_open",
    "logon",
]
