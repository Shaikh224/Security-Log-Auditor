"""
log_parser.py
-------------
Deterministic parsing + feature extraction for NGINX/Apache "combined" access logs.

The philosophy: the LLM agent should REASON over structured evidence, not eyeball
raw text. So we do the heavy lifting (regex parsing, aggregation, statistical
flags) in plain Python, then hand the agent compact, pre-digested findings.

Supported log format (NGINX/Apache combined):
    127.0.0.1 - - [10/Oct/2023:13:55:36 -0700] "POST /login HTTP/1.1" 401 571 "-" "curl/7.68"
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Iterable

# Combined Log Format regex. Handles both NGINX and Apache.
_LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+)?\s?(?P<path>[^"\s]*)\s?(?P<proto>[^"]*)" '
    r'(?P<status>\d{3}) (?P<size>\S+) '
    r'"(?P<referer>[^"]*)" "(?P<agent>[^"]*)"'
)

_TS_FMT = "%d/%b/%Y:%H:%M:%S %z"

# Paths that typically represent an authentication attempt.
_AUTH_PATHS = ("/login", "/signin", "/auth", "/admin", "/wp-login", "/api/login")

# Paths that are common vulnerability-scanner probes.
_SUSPICIOUS_PATHS = (
    "/.env", "/wp-admin", "/wp-login", "/phpmyadmin", "/.git", "/shell",
    "/xmlrpc.php", "/vendor/phpunit", "/config", "/.aws", "/actuator", "/solr",
)

# Signatures of remote-code-execution / command-injection payloads. These show
# up in real logs as ThinkPHP RCE, Shellshock, and Mirai-family botnet droppers
# (e.g. "wget http://.../Yowai.x86; chmod 777; ./Yowai").
_RCE_PATTERNS = (
    "invokefunction", "call_user_func_array", "shell_exec", "eval-stdin",
    "/bin/sh", "wget ", "curl ", "chmod 777", ".x86", ".mips", ".arm",
    "${jndi:", "/etc/passwd", "base64_decode",
)


@dataclass
class LogEntry:
    ip: str
    timestamp: datetime | None
    method: str
    path: str
    status: int
    size: int
    user_agent: str
    raw: str


@dataclass
class IPProfile:
    """Aggregated behavior for a single source IP."""
    ip: str
    total_requests: int = 0
    failed_auth: int = 0          # 401/403 on auth paths
    success_auth: int = 0         # 200/302 on auth paths
    status_counts: Counter = field(default_factory=Counter)
    paths: Counter = field(default_factory=Counter)
    user_agents: set = field(default_factory=set)
    suspicious_path_hits: int = 0
    rce_hits: int = 0
    rce_samples: list = field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def window_seconds(self) -> float:
        if self.first_seen and self.last_seen:
            return (self.last_seen - self.first_seen).total_seconds()
        return 0.0

    def to_summary(self) -> dict:
        """Compact, LLM-friendly view — the evidence the agent reasons over."""
        window = self.window_seconds()
        rpm = round(self.total_requests / (window / 60), 2) if window > 0 else self.total_requests
        return {
            "ip": self.ip,
            "total_requests": self.total_requests,
            "failed_auth_attempts": self.failed_auth,
            "successful_auth": self.success_auth,
            "requests_per_minute": rpm,
            "activity_window_seconds": round(window, 1),
            "distinct_user_agents": len(self.user_agents),
            "user_agents": sorted(self.user_agents)[:5],
            "suspicious_path_hits": self.suspicious_path_hits,
            "rce_exploit_attempts": self.rce_hits,
            "rce_payload_samples": self.rce_samples[:2],
            "top_paths": self.paths.most_common(5),
            "status_breakdown": dict(self.status_counts),
        }


def parse_line(line: str) -> LogEntry | None:
    m = _LOG_RE.match(line.strip())
    if not m:
        return None
    g = m.groupdict()
    try:
        ts = datetime.strptime(g["ts"], _TS_FMT)
    except (ValueError, KeyError):
        ts = None
    try:
        size = int(g["size"])
    except (ValueError, TypeError):
        size = 0
    return LogEntry(
        ip=g["ip"],
        timestamp=ts,
        method=(g["method"] or "").strip(),
        path=g["path"] or "",
        status=int(g["status"]),
        size=size,
        user_agent=g["agent"],
        raw=line.strip(),
    )


def parse_log_file(path: str) -> list[LogEntry]:
    entries: list[LogEntry] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            entry = parse_line(line)
            if entry:
                entries.append(entry)
    return entries


def _is_auth_path(path: str) -> bool:
    return any(path.lower().startswith(p) for p in _AUTH_PATHS)


def _is_suspicious_path(path: str) -> bool:
    return any(s in path.lower() for s in _SUSPICIOUS_PATHS)


def _rce_signature(raw: str) -> bool:
    return any(p in raw.lower() for p in _RCE_PATTERNS)


def build_profiles(entries: Iterable[LogEntry]) -> dict[str, IPProfile]:
    profiles: dict[str, IPProfile] = defaultdict(lambda: IPProfile(ip=""))
    for e in entries:
        p = profiles[e.ip]
        p.ip = e.ip
        p.total_requests += 1
        p.status_counts[e.status] += 1
        p.paths[e.path] += 1
        if e.user_agent and e.user_agent != "-":
            p.user_agents.add(e.user_agent)

        if _is_auth_path(e.path):
            if e.status in (401, 403):
                p.failed_auth += 1
            elif e.status in (200, 302):
                p.success_auth += 1
        if _is_suspicious_path(e.path):
            p.suspicious_path_hits += 1
        if _rce_signature(e.raw):
            p.rce_hits += 1
            if len(p.rce_samples) < 2:
                # Truncate — payloads can be long; keep the report readable.
                p.rce_samples.append(e.raw[:200])

        if e.timestamp:
            if p.first_seen is None or e.timestamp < p.first_seen:
                p.first_seen = e.timestamp
            if p.last_seen is None or e.timestamp > p.last_seen:
                p.last_seen = e.timestamp
    return dict(profiles)


# ---- Heuristic pre-flagging -------------------------------------------------
# These thresholds don't decide the incident — they surface candidates so the
# agent focuses its reasoning (and token budget) on IPs worth investigating.

BRUTE_FORCE_FAILED_THRESHOLD = 5
# Real production logs are full of aggressive-but-legitimate crawlers, so the
# pure-rate bar is set high: ~5 sustained req/sec is genuinely abnormal.
HIGH_RATE_RPM_THRESHOLD = 300
SCANNER_PATH_THRESHOLD = 3

# Search-engine / SEO crawlers that declare themselves. A high request rate
# from one of these alone is expected, not an incident — so we don't flag on
# rate when every user-agent the IP presented is a recognized good bot.
_KNOWN_GOOD_BOTS = (
    "googlebot", "bingbot", "ahrefsbot", "yandexbot", "duckduckbot",
    "baiduspider", "semrushbot", "applebot", "facebookexternalhit",
    "slackbot", "petalbot", "dotbot", "mj12bot",
)


def _all_declared_good_bot(profile: IPProfile) -> bool:
    if not profile.user_agents:
        return False
    return all(
        any(bot in ua.lower() for bot in _KNOWN_GOOD_BOTS)
        for ua in profile.user_agents
    )


def flag_candidates(profiles: dict[str, IPProfile], top_n: int | None = None) -> list[dict]:
    """Return summaries for IPs that trip at least one heuristic, worst first.

    top_n: if set, keep only the highest-priority N candidates — keeps the
    incident report (and any downstream LLM token budget) focused on the worst
    offenders instead of every noisy-but-benign crawler.
    """
    flagged: list[tuple[int, dict]] = []
    for prof in profiles.values():
        reasons = []
        score = 0

        # Score by severity TIER first (big fixed weights), then magnitude, so a
        # critical exploit always outranks a noisy-but-benign high request rate.
        if prof.rce_hits >= 1:
            reasons.append(f"{prof.rce_hits} RCE / command-injection payload(s)")
            score += 1000 + prof.rce_hits

        if prof.failed_auth >= BRUTE_FORCE_FAILED_THRESHOLD:
            reasons.append(f"{prof.failed_auth} failed auth attempts")
            score += 400 + prof.failed_auth
            if prof.success_auth > 0:
                score += 400  # likely successful compromise

        if prof.suspicious_path_hits >= SCANNER_PATH_THRESHOLD:
            reasons.append(f"{prof.suspicious_path_hits} scanner-style path probes")
            score += 200 + prof.suspicious_path_hits

        window = prof.window_seconds()
        rpm = prof.total_requests / (window / 60) if window > 0 else 0
        if rpm >= HIGH_RATE_RPM_THRESHOLD and not _all_declared_good_bot(prof):
            reasons.append(f"high request rate (~{rpm:.0f} req/min)")
            score += min(int(rpm), 100)  # capped so rate can't outweigh a real exploit

        if len(prof.user_agents) == 0 and prof.total_requests > 10:
            reasons.append("no/blank user-agent across many requests")
            score += 5

        if reasons:
            summary = prof.to_summary()
            summary["heuristic_reasons"] = reasons
            summary["priority_score"] = score
            flagged.append((score, summary))

    flagged.sort(key=lambda t: t[0], reverse=True)
    result = [s for _, s in flagged]
    return result[:top_n] if top_n else result


def corpus_stats(entries: list[LogEntry], profiles: dict[str, IPProfile]) -> dict:
    return {
        "total_log_lines_parsed": len(entries),
        "unique_ips": len(profiles),
        "time_range": _time_range(entries),
        "overall_status_breakdown": dict(Counter(e.status for e in entries)),
    }


def _time_range(entries: list[LogEntry]) -> dict:
    ts = [e.timestamp for e in entries if e.timestamp]
    if not ts:
        return {"start": None, "end": None}
    return {"start": min(ts).isoformat(), "end": max(ts).isoformat()}
