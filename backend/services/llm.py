"""The AI providers behind LabForge: one interface, with token counts and errors a person can act on.

A provider can write a whole lab (`complete`, JSON text that is validated here) and give a short answer in
a fixed shape (`ask`). Which providers are usable depends on the settings in the backend's environment.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, TypeVar

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

Message = dict[str, str]
T = TypeVar("T", bound=BaseModel)


class LLMError(RuntimeError):
    """A provider could not answer. The text is for the person using LabForge and holds no secrets."""


class Answer(BaseModel):
    """Base of every fixed-shape answer. No extra keys: some providers insist on that."""

    model_config = ConfigDict(extra="forbid")


@dataclass
class Usage:
    calls: int = 0
    input: int = 0  # not from a cache
    output: int = 0
    cache_read: int = 0
    cache_write: int = 0

    def add(self, input: int = 0, output: int = 0, cache_read: int = 0, cache_write: int = 0) -> None:
        self.calls += 1
        self.input += input or 0
        self.output += output or 0
        self.cache_read += cache_read or 0
        self.cache_write += cache_write or 0


class LLMProvider(ABC):
    name: str
    model: str = ""
    max_output: int | None = None  # a ceiling on one answer; the quality report needs one to keep its budget

    @property
    def usage(self) -> Usage:
        if not hasattr(self, "_usage"):
            self._usage = Usage()
        return self._usage

    @abstractmethod
    async def complete(self, messages: list[Message]) -> str:
        """Return the raw JSON text for a conversation of {role, content} messages."""

    async def ask(self, messages: list[Message], shape: type[T]) -> T:
        """A short answer in a fixed shape."""
        raise LLMError(f"{self.name} cannot answer questions")

    @staticmethod
    def _read(text: str, shape: type[T]) -> T:
        try:
            return shape.model_validate_json(strip_fence(text))
        except ValidationError:
            raise LLMError("the AI's answer was not in the expected form; try again") from None


def split_system(messages: list[Message]) -> tuple[str, list[Message]]:
    system = "\n".join(m["content"] for m in messages if m["role"] == "system")
    return system, [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] != "system"]


def strip_fence(text: str) -> str:
    """JSON without the ``` some models put around it."""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1]
        text = text.rsplit("```", 1)[0]
    return text.strip()


def lab_schema() -> dict[str, Any]:
    from models.lab_spec import CanonicalLabSpec

    return CanonicalLabSpec.model_json_schema()


# ---------------------------------------------------------------------- OpenAI
class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(self, api_key: str, model: str | None = None, base_url: str | None = None) -> None:
        from openai import AsyncOpenAI

        self.client = AsyncOpenAI(api_key=api_key, base_url=base_url)
        self.model = model or os.getenv("OPENAI_MODEL") or "gpt-5"

    async def _send(self, messages: list[Message], name: str, schema: dict[str, Any]) -> str:
        import openai

        system, conversation = split_system(messages)
        extra = {"max_output_tokens": self.max_output} if self.max_output else {}
        try:
            response = await self.client.responses.create(
                model=self.model,
                instructions=system,
                input=conversation,
                # Free-form DO/AS3 objects cannot satisfy strict mode; the checks here enforce correctness instead.
                text={"format": {"type": "json_schema", "name": name, "schema": schema, "strict": False}},
                **extra,
            )
        except openai.AuthenticationError:
            raise LLMError("OpenAI did not accept the API key: check OPENAI_API_KEY") from None
        except openai.RateLimitError:
            raise LLMError("OpenAI is limiting requests, or the account has no credit left") from None
        except openai.APIStatusError as exc:
            raise LLMError(f"OpenAI answered with HTTP {exc.status_code}") from None
        except openai.APIConnectionError:
            raise LLMError("OpenAI could not be reached") from None
        if response.usage:
            cached = getattr(response.usage.input_tokens_details, "cached_tokens", 0) or 0
            self.usage.add(response.usage.input_tokens - cached, response.usage.output_tokens, cached)
        return response.output_text

    async def complete(self, messages: list[Message]) -> str:
        return await self._send(messages, "CanonicalLabSpec", lab_schema())

    async def ask(self, messages: list[Message], shape: type[T]) -> T:
        return self._read(await self._send(messages, shape.__name__, shape.model_json_schema()), shape)


# ---------------------------------------------------------------------- Gemini
class GeminiProvider(LLMProvider):
    name = "gemini"

    def __init__(self, api_key: str, model: str | None = None) -> None:
        from google import genai

        self.client = genai.Client(api_key=api_key)
        self.model = model or os.getenv("GEMINI_MODEL") or "gemini-2.5-pro"

    async def _send(self, messages: list[Message], schema: dict[str, Any]) -> str:
        from google.genai import errors, types

        system, conversation = split_system(messages)
        contents = [types.Content(role="model" if m["role"] == "assistant" else "user", parts=[types.Part(text=m["content"])]) for m in conversation]
        try:
            response = await self.client.aio.models.generate_content(
                model=self.model,
                contents=contents,
                config=types.GenerateContentConfig(
                    system_instruction=system, response_mime_type="application/json", response_json_schema=schema, temperature=0.4, max_output_tokens=self.max_output,
                ),
            )
        except errors.APIError as exc:
            why = {400: "it did not accept the request or the API key", 401: "the API key was refused", 403: "the API key was refused", 429: "too many requests, or no quota left"}.get(exc.code, f"HTTP {exc.code}")
            raise LLMError(f"Gemini could not answer: {why}") from None
        if u := response.usage_metadata:
            cached = u.cached_content_token_count or 0
            self.usage.add((u.prompt_token_count or 0) - cached, (u.candidates_token_count or 0) + (u.thoughts_token_count or 0), cached)
        return response.text or ""

    async def complete(self, messages: list[Message]) -> str:
        return await self._send(messages, lab_schema())

    async def ask(self, messages: list[Message], shape: type[T]) -> T:
        return self._read(await self._send(messages, shape.model_json_schema()), shape)


# ---------------------------------------------------------------------- Ollama: models on your own machines
class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(self, model: str, host: str | None = None, client: httpx.AsyncClient | None = None) -> None:
        self.model = model
        host = host or os.getenv("OLLAMA_HOST") or "http://localhost:11434"
        self.host = (host if "://" in host else f"http://{host}").rstrip("/")
        self.client = client or httpx.AsyncClient(timeout=httpx.Timeout(3600, connect=10))

    async def _send(self, messages: list[Message], shape: dict[str, Any] | str) -> str:
        # Without num_ctx Ollama keeps only the last few thousand tokens and silently drops the rest.
        options: dict[str, Any] = {"num_ctx": int(os.getenv("OLLAMA_NUM_CTX") or 32768)}
        if self.max_output:
            options["num_predict"] = self.max_output
        try:
            r = await self.client.post(f"{self.host}/api/chat", json={"model": self.model, "messages": messages, "stream": False, "format": shape, "options": options})
        except httpx.HTTPError:
            raise LLMError(f"Ollama could not be reached at {self.host}: is it running?") from None
        if r.status_code == 404:
            raise LLMError(f"Ollama does not have the model '{self.model}': run 'ollama pull {self.model}'")
        if r.status_code != 200:
            raise LLMError(f"Ollama answered with HTTP {r.status_code}")
        body = r.json()
        self.usage.add(body.get("prompt_eval_count", 0), body.get("eval_count", 0))
        return str(body.get("message", {}).get("content", ""))

    async def complete(self, messages: list[Message]) -> str:
        return await self._send(messages, "json")  # the full lab schema is too large for most local models

    async def ask(self, messages: list[Message], shape: type[T]) -> T:
        return self._read(await self._send(messages, shape.model_json_schema()), shape)


# ---------------------------------------------------------------------- which ones are set up
LABELS = {"openai": "OpenAI", "gemini": "Gemini", "claude": "Claude", "ollama": "Ollama"}
SETUP = "Set up an AI provider on the backend (OPENAI_API_KEY, GEMINI_API_KEY, ANTHROPIC_API_KEY or OLLAMA_MODEL)"


def available() -> dict[str, bool]:
    claude = any(os.getenv(k) for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE")) or os.getenv("LABFORGE_CLAUDE_SIGNED_IN", "").lower() in ("1", "true", "yes")
    return {
        "openai": bool(os.getenv("OPENAI_API_KEY")),
        "gemini": bool(os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")),
        "claude": claude,
        "ollama": bool(os.getenv("OLLAMA_MODEL")),
    }


def default_name() -> str | None:
    """LABFORGE_PROVIDER if it is set up, else the first that is."""
    ready = available()
    wish = os.getenv("LABFORGE_PROVIDER", "").lower()
    return wish if ready.get(wish) else next((n for n, ok in ready.items() if ok), None)


def make(name: str | None = None) -> LLMProvider:
    name = name if name and name != "auto" else default_name()
    if name is None:
        raise LLMError(SETUP)
    if not available().get(name):
        need = {"openai": "OPENAI_API_KEY is not set", "gemini": "GEMINI_API_KEY (or GOOGLE_API_KEY) is not set", "claude": "ANTHROPIC_API_KEY is not set", "ollama": "OLLAMA_MODEL is not set"}
        raise LLMError(f"{need.get(name, f'unknown provider {name}')} on the backend")
    if name == "openai":
        return OpenAIProvider(os.environ["OPENAI_API_KEY"], base_url=os.getenv("OPENAI_BASE_URL") or None)
    if name == "gemini":
        return GeminiProvider(os.getenv("GEMINI_API_KEY") or os.environ["GOOGLE_API_KEY"])
    if name == "ollama":
        return OllamaProvider(os.environ["OLLAMA_MODEL"])
    from services.llm_claude import ClaudeProvider

    return ClaudeProvider()
