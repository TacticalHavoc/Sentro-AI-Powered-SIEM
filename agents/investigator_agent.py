from typing import List, Tuple, Dict, Any
from pydantic import BaseModel, Field
from agents.adk_wrapper import generate_structured_content

class InvestigatorOutput(BaseModel):
    threat_timeline: List[str] = Field(..., description="Chronological timeline of correlated security events.")
    mitre_enrichment: List[str] = Field(..., description="List of matched MITRE ATT&CK tactic tags (e.g., T1110, T1078).")
    justification: str = Field(..., description="Analyst summary of correlated findings.")

def investigate_host(log_content: str, source_ip: str) -> Tuple[InvestigatorOutput, Dict[str, Any]]:
    """
    Investigates host history, generates a threat timeline, and enriches it with MITRE tags.
    """
    system_instruction = (
        "You are a professional SOC Investigator Agent. Your role is to correlate the provided log "
        "with historical server activities, identify potential MITRE ATT&CK tactics, and build a "
        "detailed security event timeline."
    )
    prompt = f"Investigate log: '{log_content}'\nSource IP: '{source_ip}'"
    
    result, telemetry = generate_structured_content(
        system_instruction=system_instruction,
        prompt=prompt,
        response_schema=InvestigatorOutput
    )
    return result, telemetry
