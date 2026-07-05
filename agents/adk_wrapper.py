import os
import time
from typing import Type, Tuple, Dict, Any
# pyrefly: ignore [missing-import]
from pydantic import BaseModel
# pyrefly: ignore [missing-import]
from dotenv import load_dotenv
# pyrefly: ignore [missing-import]
from google import genai
# pyrefly: ignore [missing-import]
from google.genai import types

load_dotenv(os.path.join(os.path.dirname(__file__), '../.env'))

_client = None

def get_gemini_client() -> genai.Client:
    """Returns a cached, initialized Google GenAI Client."""
    global _client
    if _client is None:
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise ValueError("GEMINI_API_KEY is not set.")
        _client = genai.Client(api_key=api_key)
    return _client

def generate_structured_content(
    system_instruction: str,
    prompt: str,
    response_schema: Type[BaseModel],
    model: str = "gemini-2.5-flash"
) -> Tuple[BaseModel, Dict[str, Any]]:
    """
    Calls the Gemini API and returns a Pydantic-parsed structured response
    plus telemetry (token counts, latency, cost).

    The output is constrained to a fixed JSON schema so free-text instructions
    embedded in logs cannot alter control flow even if the LLM reads them.
    """
    client = get_gemini_client()
    start_time = time.time()

    config = types.GenerateContentConfig(
        system_instruction=system_instruction,
        response_mime_type="application/json",
        response_schema=response_schema,
        temperature=0.1,
    )

    # 1. Pacing delay to avoid exceeding free-tier 15 RPM limit
    time.sleep(4.0)

    # 2. Retry loop for rate-limiting
    import sys
    max_retries = 6
    for attempt in range(max_retries):
        try:
            response = client.models.generate_content(
                model=model,
                contents=prompt,
                config=config,
            )
            break
        except Exception as e:
            err_str = str(e)
            if ("429" in err_str or "RESOURCE_EXHAUSTED" in err_str) and attempt < max_retries - 1:
                # Exponential backoff with jitter: 5, 7, 11, 19, 35 seconds
                wait_time = (2 ** attempt) + 4.0
                print(f"       [Gemini API 429] Rate limit hit. Waiting {wait_time:.1f}s before retry (attempt {attempt+1}/{max_retries})...", file=sys.stderr)
                time.sleep(wait_time)
            else:
                raise e

    latency = time.time() - start_time

    prompt_tokens = 0
    candidate_tokens = 0
    if response.usage_metadata:
        prompt_tokens = response.usage_metadata.prompt_token_count or 0
        candidate_tokens = response.usage_metadata.candidates_token_count or 0

    # Gemini 2.5 Flash pricing: $0.075/1M input, $0.30/1M output
    cost = (prompt_tokens * 0.075 / 1_000_000) + (candidate_tokens * 0.30 / 1_000_000)

    telemetry: Dict[str, Any] = {
        "prompt_tokens": prompt_tokens,
        "candidate_tokens": candidate_tokens,
        "total_tokens": prompt_tokens + candidate_tokens,
        "latency": latency,
        "cost": cost,
    }

    parsed_result = response_schema.model_validate_json(response.text)
    return parsed_result, telemetry
