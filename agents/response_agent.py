from typing import Tuple, Dict, Any
from pydantic import BaseModel, Field
from agents.adk_wrapper import generate_structured_content

class ResponseOutput(BaseModel):
    remediation_plan: str = Field(..., description="Drafted remediation playbook instructions (e.g. ACTION: Invoke MCP tool 'block_ip' on target <ip>).")
    isolation_recommended: bool = Field(..., description="Flag specifying if firewall isolation is requested.")
    justification: str = Field(..., description="Security context explanation for the action.")

def draft_response(log_content: str, source_ip: str, severity: int) -> Tuple[ResponseOutput, Dict[str, Any]]:
    """
    Drafts containment strategies and playbooks for the triage response.
    Never approves or executes containment actions autonomously.
    """
    system_instruction = (
        "You are a professional SOC Response Agent. Your role is to draft containment and remediation "
        "strategies for security threats. You must write a clear playbook directive. "
        "IMPORTANT: You are only allowed to DRAFT containment strategies. You cannot authorize or execute actions."
    )
    prompt = (
        f"Draft a containment plan for:\n"
        f"Log: '{log_content}'\n"
        f"Source IP: '{source_ip}'\n"
        f"Assessed Severity: {severity}/10"
    )
    
    result, telemetry = generate_structured_content(
        system_instruction=system_instruction,
        prompt=prompt,
        response_schema=ResponseOutput
    )
    return result, telemetry
