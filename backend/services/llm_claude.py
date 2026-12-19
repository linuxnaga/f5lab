"""Claude as a LabForge provider, through the official Anthropic SDK."""

from __future__ import annotations

import os
from typing import Any, TypeVar

import anthropic
from pydantic import BaseModel

from services.llm import LLMError, LLMProvider, Message, split_system, strip_fence

T = TypeVar("T", bound=BaseModel)
LAB_TOKENS, ANSWER_TOKENS = 64_000, 16_000


class ClaudeProvider(LLMProvider):
    name = "claude"

    def __init__(self, model: str | None = None, client: anthropic.AsyncAnthropic | None = None) -> None:
        # Credentials come from the environment: an API key, or a sign-in made with `ant auth login`.
        self.client = client or anthropic.AsyncAnthropic()
        self.model = model or os.getenv("ANTHROPIC_MODEL") or "claude-opus-5-5"

    async def _send(self, messages: list[Message], ceiling: int, output: dict[str, Any]) -> str:
        system, conversation = split_system(messages)
        try:
            # Streamed, because a whole lab can take minutes. If Claude's safety checks decline a request (a lab about
            # attacks can look like one), the API passes it to a fallback model in the same call.
            async with self.client.beta.messages.stream(
                model=self.model,
                max_tokens=min(ceiling, self.max_output or ceiling),
                system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                messages=conversation,  # type: ignore[arg-type]
                output_config=output,  # type: ignore[arg-type]
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            ) as stream:
                response = await stream.get_final_message()
        except anthropic.AuthenticationError:
            raise LLMError("Claude did not accept the credentials: check ANTHROPIC_API_KEY, or sign in again") from None
        except anthropic.PermissionDeniedError:
            raise LLMError("These Claude credentials may not use this model") from None
        except anthropic.NotFoundError:
            raise LLMError(f"Claude has no model called '{self.model}': check ANTHROPIC_MODEL") from None
        except anthropic.RateLimitError:
            raise LLMError("Claude is limiting requests; try again in a minute") from None
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Claude answered with HTTP {exc.status_code}") from None
        except anthropic.APIConnectionError:
            raise LLMError("Claude could not be reached") from None
        u = response.usage
        self.usage.add(u.input_tokens, u.output_tokens, u.cache_read_input_tokens or 0, u.cache_creation_input_tokens or 0)
        if response.stop_reason == "refusal":
            raise LLMError("Claude declined this request; describe the fault in other words")
        if response.stop_reason == "max_tokens":
            raise LLMError("Claude's answer was cut off because it was too long; try again")
        return "".join(b.text for b in response.content if b.type == "text")

    async def complete(self, messages: list[Message]) -> str:
        # AS3 and DO are free-form objects, which structured outputs cannot describe. The prompt asks for JSON
        # only, and every lab is validated here anyway.
        return strip_fence(await self._send(messages, LAB_TOKENS, {"effort": "high"}))

    async def ask(self, messages: list[Message], shape: type[T]) -> T:
        text = await self._send(messages, ANSWER_TOKENS, {"effort": "low", "format": {"type": "json_schema", "schema": shape.model_json_schema()}})
        return self._read(text, shape)
