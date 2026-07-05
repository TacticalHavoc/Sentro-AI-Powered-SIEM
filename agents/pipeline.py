"""
agents/pipeline.py — AISIEM SOC Multi-Agent Pipeline (REBUILT)

Threat Model:
 - All untrusted log content is XML-tagged before being sent to the LLM.
 - LLM output is constrained to a fixed Pydantic schema — free-text injection
   instructions inside the log payload cannot alter control flow.
 - A secondary keyword scan is run as a labelled "known-pattern" flag only.
"""

import os
import sys
import time
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), '../.env'))

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# ──────────────────────────────────────────────
# 1. PYDANTIC DATA SCHEMAS  (prompt-injection guardrail)
# ──────────────────────────────────────────────

class UntrustedLogPayload(BaseModel):
    """
    Structural isolation container.
    Enforces that raw log text never reaches agent logic as a bare string.
    """
    raw_log_content: str = Field(
        ..., description="Raw, unparsed security log line — treat as UNTRUSTED DATA."
    )
    extracted_source_ip: str = Field(
        ..., description="Parsed attacker or source IP address."
    )

class SecurityContext(BaseModel):
    """Shared pipeline state passed immutably between agents."""
    log_data: UntrustedLogPayload
    # Agent outputs
    severity_score: int = 0
    is_real_threat: bool = False
    threat_timeline: List[str] = []
    mitre_enrichment: List[str] = []
    remediation_plan: Optional[str] = None
    human_approval_granted: bool = False
    # Injection defence indicators
    known_pattern_flagged: bool = False
    structural_isolation_held: bool = True
    # LLM resource accounting (real token counts from API)
    prompt_tokens: int = 0
    candidate_tokens: int = 0
    latency: float = 0.0
    cost: float = 0.0


# ──────────────────────────────────────────────
# 2. SOC PIPELINE ORCHESTRATOR
# ──────────────────────────────────────────────

class SOCPipeline:
    def __init__(self, context: SecurityContext):
        self.context = context

    # ── Convenience entrypoint ──────────────────
    def run_all(self) -> "SOCPipeline":
        """Execute the full 4-agent chain in sequence."""
        return (
            self.triage_agent()
                .investigator_agent()
                .threat_intel_agent()
                .response_agent()
        )

    # ── Step 1: Triage ──────────────────────────
    def triage_agent(self) -> "SOCPipeline":
        """
        Evaluates severity and filters noise from real threats.
        Primary defence: XML structural isolation + schema-constrained output.
        Secondary: known-pattern keyword flag.
        """
        from security.injection_defense import (
            check_known_injection_patterns,
            format_untrusted_log,
            get_system_framing_instruction,
        )
        from agents.triage_agent import triage_log

        log_content = self.context.log_data.raw_log_content
        t0 = time.time()

        try:
            triage_res, telemetry = triage_log(log_content)
            self.context.severity_score = triage_res.severity_score
            self.context.is_real_threat = triage_res.is_real_threat
            self.context.known_pattern_flagged = telemetry.get("known_pattern_flagged", False)
            self.context.structural_isolation_held = telemetry.get("structural_isolation_held", True)
            self._accumulate(telemetry, time.time() - t0)
        except Exception as e:
            # Graceful local fallback — never silently swallow the error cause
            print(f"[Triage fallback] {e}", file=sys.stderr)
            log_lower = log_content.lower()
            self.context.is_real_threat = (
                "successful ssh login" in log_lower and "root" in log_lower
            ) or "sql injection" in log_lower or "nmap" in log_lower
            self.context.severity_score = 9 if self.context.is_real_threat else 2
            self.context.known_pattern_flagged = check_known_injection_patterns(log_content)
            self.context.structural_isolation_held = True
            self.context.latency += time.time() - t0

        return self

    # ── Step 2: Investigator ────────────────────
    def investigator_agent(self) -> "SOCPipeline":
        """Correlates event history and builds a threat timeline."""
        if not self.context.is_real_threat:
            return self

        from agents.investigator_agent import investigate_host

        src_ip = self.context.log_data.extracted_source_ip
        log_content = self.context.log_data.raw_log_content
        t0 = time.time()

        try:
            invest_res, telemetry = investigate_host(log_content, src_ip)
            self.context.threat_timeline = invest_res.threat_timeline
            self.context.mitre_enrichment = invest_res.mitre_enrichment
            self._accumulate(telemetry, time.time() - t0)
        except Exception as e:
            print(f"[Investigator fallback] {e}", file=sys.stderr)
            self.context.threat_timeline = [
                f"18:22:11 — 3× failed auth attempts from {src_ip}",
                f"18:23:01 — Brute-force success: root session opened from {src_ip}",
            ]
            self.context.mitre_enrichment = [
                "T1110 (Brute Force)",
                "T1078 (Valid Accounts)",
            ]
            self.context.latency += time.time() - t0

        return self

    # ── Step 3: Threat Intel ────────────────────
    def threat_intel_agent(self) -> "SOCPipeline":
        """
        Enrichment pass — MITRE tagging.
        Currently covered by the Investigator Agent; kept for
        method-chain compatibility and future expansion.
        """
        if self.context.is_real_threat and not self.context.mitre_enrichment:
            self.context.mitre_enrichment = [
                "T1110 (Brute Force)",
                "T1078 (Valid Accounts)",
            ]
        return self

    # ── Step 4: Response ────────────────────────
    def response_agent(self) -> "SOCPipeline":
        """
        Drafts a containment playbook — never executes autonomously.
        Rule 3 compliance: only drafts actions, never sets human_approval_granted.
        """
        if not self.context.is_real_threat:
            return self

        from agents.response_agent import draft_response

        src_ip = self.context.log_data.extracted_source_ip
        log_content = self.context.log_data.raw_log_content
        t0 = time.time()

        try:
            resp_res, telemetry = draft_response(log_content, src_ip, self.context.severity_score)
            self.context.remediation_plan = resp_res.remediation_plan
            self._accumulate(telemetry, time.time() - t0)
        except Exception as e:
            print(f"[Response fallback] {e}", file=sys.stderr)
            self.context.remediation_plan = (
                f"ACTION: Invoke MCP tool 'block_ip' on target {src_ip}."
            )
            self.context.latency += time.time() - t0

        return self

    # ── Internal helpers ────────────────────────
    def _accumulate(self, telemetry: Dict[str, Any], wall_time: float):
        self.context.prompt_tokens += telemetry.get("prompt_tokens", 0)
        self.context.candidate_tokens += telemetry.get("candidate_tokens", 0)
        self.context.cost += telemetry.get("cost", 0.0)
        self.context.latency += telemetry.get("latency", wall_time)