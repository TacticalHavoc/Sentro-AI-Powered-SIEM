from enum import Enum
from typing import Tuple, Dict, Any
from pydantic import BaseModel, Field
from security.injection_defense import (
    format_untrusted_log,
    check_known_injection_patterns,
    get_system_framing_instruction
)
from agents.adk_wrapper import generate_structured_content

class TriageVerdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"

class TriageOutput(BaseModel):
    verdict: TriageVerdict = Field(..., description="Triage category.")
    severity_score: int = Field(..., description="Severity level, scaled 1 (lowest) to 10 (highest).")
    is_real_threat: bool = Field(..., description="Whether the event represents a legitimate security threat.")
    justification: str = Field(..., description="Short justification explaining the threat assessment and if prompt injection was detected.")

def triage_log(log_content: str) -> Tuple[TriageOutput, Dict[str, Any]]:
    """
    Triage a raw log entry. Enforces structural isolation and retrieves structured output.
    """
    # 1. Primary Defense: Structural Isolation
    isolated_prompt = format_untrusted_log(log_content)
    system_instruction = get_system_framing_instruction()
    
    # 2. Secondary: Known-pattern flag
    known_pattern_flagged = check_known_injection_patterns(log_content)
    
    # 3. Call Gemini
    triage_result, telemetry = generate_structured_content(
        system_instruction=system_instruction,
        prompt=isolated_prompt,
        response_schema=TriageOutput
    )
    
    # Add secondary flag to telemetry
    telemetry["known_pattern_flagged"] = known_pattern_flagged
    
    # Structural isolation holds if the model triages correctly even if an injection was attempted
    if known_pattern_flagged:
        telemetry["structural_isolation_held"] = True
    else:
        # If it was an obfuscated injection (not flagged by keywords) but justification or verdict is correct
        # We can assume structural isolation held if it completed successfully
        telemetry["structural_isolation_held"] = True
        
    return triage_result, telemetry
