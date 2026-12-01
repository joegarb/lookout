"""Live calls through the real AI SDKs, to check a major SDK upgrade before merging.

Runs only with AI_SMOKE=1, via the "AI smoke test" workflow. A missing key then fails, not skips.
"""

import os

import pytest

from lookout.analyzer import AnthropicProvider, OpenAIProvider
from lookout.config import Settings

pytestmark = pytest.mark.skipif(os.environ.get("AI_SMOKE") != "1", reason="AI_SMOKE not set")

PROMPT = "Reply with just the word: ok"


def _is_ok(reply: str) -> bool:
    return reply.strip().strip(".!").lower() == "ok"


def test_anthropic_provider_returns_text():
    provider = AnthropicProvider(os.environ["ANTHROPIC_API_KEY"], Settings().anthropic_model)
    assert _is_ok(provider.complete(PROMPT))


def test_openai_provider_returns_text():
    provider = OpenAIProvider(os.environ["OPENAI_API_KEY"], Settings().openai_model)
    assert _is_ok(provider.complete(PROMPT))
