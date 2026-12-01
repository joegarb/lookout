"""Live calls through the real AI SDKs, to check a major SDK upgrade before merging.

Skipped unless the API key is set. Run via the "AI smoke test" workflow.
"""

import os

import pytest

from lookout.analyzer import AnthropicProvider, OpenAIProvider
from lookout.config import Settings

PROMPT = "Reply with just the word: ok"


@pytest.mark.skipif(not os.environ.get("ANTHROPIC_API_KEY"), reason="ANTHROPIC_API_KEY not set")
def test_anthropic_provider_returns_text():
    provider = AnthropicProvider(os.environ["ANTHROPIC_API_KEY"], Settings().anthropic_model)
    assert "ok" in provider.complete(PROMPT).lower()


@pytest.mark.skipif(not os.environ.get("OPENAI_API_KEY"), reason="OPENAI_API_KEY not set")
def test_openai_provider_returns_text():
    provider = OpenAIProvider(os.environ["OPENAI_API_KEY"], Settings().openai_model)
    assert "ok" in provider.complete(PROMPT).lower()
