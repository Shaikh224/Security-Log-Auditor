"""
security_agent.py
-----------------
An autonomous AI security-analyst agent built on LangChain.

Pipeline:
    raw access log  ->  deterministic parser (log_parser.py)  ->  structured
    evidence  ->  LangChain agent w/ tools  ->  JSON incident report.

The agent is given TOOLS (not just a blob of text) so it can decide what to
investigate: pull the flagged IPs, drill into a specific IP's profile, then
write its findings. This is the "autonomous" part — it chooses the calls.

Run:
    python security_agent.py --log sample_access.log --out incident_report.json

Requires a Google Gemini API key (GOOGLE_API_KEY) by default. Falls back to a
fully deterministic, no-LLM report if the key or LangChain is unavailable, so
the tool is always demonstrable.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

# Load GOOGLE_API_KEY (and anything else) from a local .env if present.
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

import log_parser as lp

# ---------------------------------------------------------------------------
# Shared analysis state. The tools read from this so the LLM never has to be
# handed the entire (potentially huge) log — it queries the digest instead.
# ---------------------------------------------------------------------------


class Analysis:
    def __init__(self, log_path: str, top_n: int | None = None):
        self.log_path = log_path
        self.entries = lp.parse_log_file(log_path)
        self.profiles = lp.build_profiles(self.entries)
        self.flagged = lp.flag_candidates(self.profiles, top_n=top_n)
        self.stats = lp.corpus_stats(self.entries, self.profiles)

    def flagged_summary(self) -> str:
        if not self.flagged:
            return "No IPs tripped the pre-flag heuristics."
        return json.dumps(self.flagged, indent=2, default=str)

    def ip_detail(self, ip: str) -> str:
        prof = self.profiles.get(ip)
        if not prof:
            return f"No records for IP {ip}."
        return json.dumps(prof.to_summary(), indent=2, default=str)


SYSTEM_PROMPT = """You are a senior SOC (Security Operations Center) analyst.
You are given pre-digested evidence from a web server access log. Your job:

1. Review the flagged source IPs (use the get_flagged_ips tool).
2. Investigate any IP that looks like a genuine threat (get_ip_detail).
3. Classify each real incident. Threat types you may assign:
   - "rce_exploit"        : remote-code-execution / command-injection payloads
                            (ThinkPHP invokefunction, shell_exec, wget of a
                            .x86/.arm binary, Mirai droppers, Log4Shell jndi)
   - "brute_force"        : many failed auth attempts from one IP
   - "credential_stuffing": failed auths across many accounts/paths
   - "vulnerability_scan" : probing for known-vulnerable paths (/.env, /wp-admin...)
   - "dos_suspected"      : abnormally high request rate
   - "anomalous_origin"   : blank/rotating user agents, odd behavior
4. Assign severity: "critical" | "high" | "medium" | "low".
   - ANY rce_exploit attempt is "critical" — it targets code execution.
   - A brute force that SUCCEEDED (failed attempts then a successful auth) is critical.
   - Rate alone (no auth failures, no probes) is usually benign crawler traffic;
     report it as "low" for review, or omit if clearly a known bot.

Be precise and do not invent IPs or numbers that aren't in the evidence.
When done, call submit_report EXACTLY ONCE with your final structured findings.
"""


def build_tools(analysis: Analysis):
    """Create LangChain tools bound to this analysis run."""
    from langchain_core.tools import tool

    @tool
    def get_flagged_ips() -> str:
        """Return JSON of all source IPs that tripped detection heuristics,
        ordered by priority. Start here."""
        return analysis.flagged_summary()

    @tool
    def get_ip_detail(ip: str) -> str:
        """Return the full behavioral profile for a single source IP:
        request counts, status breakdown, top paths, user agents, timing."""
        return analysis.ip_detail(ip)

    @tool
    def get_corpus_stats() -> str:
        """Return overall stats about the log: total lines, unique IPs,
        time range, and status-code distribution."""
        return json.dumps(analysis.stats, indent=2, default=str)

    return [get_flagged_ips, get_ip_detail, get_corpus_stats]


def run_with_llm(analysis: Analysis, model: str) -> dict:
    """Drive the LangChain agent (LangChain v1 `create_agent` API).
    Returns the parsed incident report dict."""
    from langchain.agents import create_agent
    from langchain_google_genai import ChatGoogleGenerativeAI

    tools = build_tools(analysis)
    # max_retries lets the client back off automatically on 429 rate limits
    # (the free tier allows only a few requests/minute).
    llm = ChatGoogleGenerativeAI(
        model=model, temperature=0, max_output_tokens=8192, max_retries=6,
    )

    # create_agent returns a compiled LangGraph that loops model<->tools until
    # the model stops calling tools. We drive it with the SOC system prompt.
    agent = create_agent(llm, tools, system_prompt=SYSTEM_PROMPT)

    task = (
        "Analyze the access log and produce a JSON incident report. "
        "The report MUST be a JSON object with keys: 'incidents' (a list) and "
        "'summary' (a string). Each incident needs: source_ip, threat_type, "
        "severity, evidence (list of strings with concrete numbers), and "
        "recommended_action. Return ONLY the JSON, no prose."
    )
    result = agent.invoke({"messages": [("user", task)]})
    final_msg = result["messages"][-1]
    return _extract_json(final_msg.content)


def _extract_json(text) -> dict:
    """Pull a JSON object out of the model's text output, being forgiving.

    Handles: list-of-content-blocks, ```json fences, surrounding prose, and
    output that was truncated mid-object (walks brace depth to the last
    balanced close)."""
    if isinstance(text, list):  # some models return content blocks
        text = " ".join(
            (b.get("text", "") if isinstance(b, dict) else str(b)) for b in text
        )
    text = text.strip()

    # Strip a ```json ... ``` fence if present.
    if "```" in text:
        parts = text.split("```")
        for p in parts:
            p = p[4:] if p.lstrip().startswith("json") else p
            if "{" in p:
                text = p
                break

    start = text.find("{")
    if start == -1:
        raise ValueError("no JSON object found in model output")

    # Walk brace depth from the first '{' to the matching close, so trailing
    # prose (or a truncated tail) doesn't break json.loads.
    depth, in_str, esc = 0, False, False
    for i in range(start, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return json.loads(text[start:i + 1])
    # Unbalanced (likely truncated) — try the naive slice as a last resort.
    return json.loads(text[start:text.rfind("}") + 1])


def run_deterministic(analysis: Analysis) -> dict:
    """No-LLM fallback: apply the same classification rules directly.
    Keeps the tool demonstrable without an API key, and doubles as a baseline
    to sanity-check the agent's output."""
    incidents = []
    for s in analysis.flagged:
        ip = s["ip"]
        severity = "medium"
        threat = "anomalous_origin"
        evidence = list(s.get("heuristic_reasons", []))

        if s.get("rce_exploit_attempts", 0) >= 1:
            threat = "rce_exploit"
            severity = "critical"
            for sample in s.get("rce_payload_samples", []):
                evidence.append(f"payload: {sample}")
        elif s["failed_auth_attempts"] >= lp.BRUTE_FORCE_FAILED_THRESHOLD:
            threat = "brute_force"
            severity = "high"
            if s["successful_auth"] > 0:
                severity = "critical"
                evidence.append(
                    f"successful auth after {s['failed_auth_attempts']} failures "
                    f"— possible account compromise"
                )
        elif s["suspicious_path_hits"] >= lp.SCANNER_PATH_THRESHOLD:
            threat = "vulnerability_scan"
            severity = "high"
        elif s["requests_per_minute"] >= lp.HIGH_RATE_RPM_THRESHOLD:
            threat = "dos_suspected"
            severity = "high"

        incidents.append({
            "source_ip": ip,
            "threat_type": threat,
            "severity": severity,
            "evidence": evidence,
            "recommended_action": _recommended_action(threat),
        })

    return {
        "incidents": incidents,
        "summary": (
            f"Reviewed {analysis.stats['total_log_lines_parsed']} log lines from "
            f"{analysis.stats['unique_ips']} unique IPs; flagged "
            f"{len(incidents)} incident(s)."
        ),
    }


def _recommended_action(threat: str) -> str:
    return {
        "rce_exploit": "Block IP immediately at WAF; verify the exploited endpoint is patched and not compromised; scan host for dropped binaries (/tmp).",
        "brute_force": "Block source IP at the firewall/WAF and force password reset on targeted accounts.",
        "credential_stuffing": "Enable rate limiting and MFA; block IP; monitor affected accounts.",
        "vulnerability_scan": "Block IP; confirm probed paths return 404; patch exposed services.",
        "dos_suspected": "Apply rate limiting / connection throttling; consider IP block.",
        "anomalous_origin": "Add to watchlist and review subsequent activity.",
    }.get(threat, "Investigate further.")


def wrap_report(report: dict, analysis: Analysis, engine: str) -> dict:
    """Add standard incident-report metadata around the agent's findings."""
    return {
        "report_id": f"IR-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "analysis_engine": engine,
        "source_log": os.path.basename(analysis.log_path),
        "log_stats": analysis.stats,
        "incident_count": len(report.get("incidents", [])),
        **report,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Autonomous AI security-analyst agent")
    ap.add_argument("--log", default="sample_access.log", help="Path to access log")
    ap.add_argument("--out", default="incident_report.json", help="Output JSON path")
    ap.add_argument("--model", default="gemini-3.5-flash-lite", help="Gemini model id")
    ap.add_argument("--top", type=int, default=20,
                    help="Investigate only the top-N highest-priority IPs (0 = all)")
    ap.add_argument("--no-llm", action="store_true", help="Force deterministic mode")
    ap.add_argument("--html", nargs="?", const="index.html", default=None,
                    help="Also render an HTML dashboard (default index.html)")
    args = ap.parse_args()

    if not os.path.exists(args.log):
        print(f"[!] Log file not found: {args.log}", file=sys.stderr)
        return 1

    print(f"[*] Parsing {args.log} ...")
    analysis = Analysis(args.log, top_n=(args.top or None))
    print(f"[*] Parsed {analysis.stats['total_log_lines_parsed']} lines, "
          f"{analysis.stats['unique_ips']} unique IPs, "
          f"{len(analysis.flagged)} pre-flagged.")

    use_llm = not args.no_llm and os.environ.get("GOOGLE_API_KEY")
    engine = "deterministic-fallback"
    if use_llm:
        try:
            print(f"[*] Invoking LangChain agent ({args.model}) ...")
            report = run_with_llm(analysis, args.model)
            engine = f"langchain+{args.model}"
        except Exception as exc:  # noqa: BLE001 - demo resilience
            print(f"[!] LLM path failed ({exc}); using deterministic fallback.",
                  file=sys.stderr)
            report = run_deterministic(analysis)
    else:
        if not args.no_llm:
            print("[i] GOOGLE_API_KEY not set — running deterministic mode.")
        report = run_deterministic(analysis)

    final = wrap_report(report, analysis, engine)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(final, fh, indent=2)

    print(f"\n[+] Wrote {final['incident_count']} incident(s) to {args.out}")

    if args.html:
        import report_html
        report_html.render(args.out, args.html)
        print(f"[+] Rendered HTML dashboard -> {args.html}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
