"""Shared LLM client (OpenAI-compatible API) for all agents."""
import os
from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()


def get_client() -> OpenAI:
    api_key = os.getenv("OPENAI_API_KEY")
    base_url = os.getenv("OPENAI_BASE_URL")
    if not api_key:
        raise ValueError(
            "OPENAI_API_KEY not set. Create a .env file with OPENAI_API_KEY=sk-..."
        )
    return OpenAI(api_key=api_key, base_url=base_url if base_url else None)


def get_model() -> str:
    return os.getenv("OPENAI_MODEL", "gpt-4o")
