"""AI orchestrator: prompt pipeline, structured outputs and the self-healing validation loop."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from abc import ABC, abstractmethod
from typing import Any

from models.lab_spec import (
    BACKEND_IP,
    BIGIP_EXTERNAL_SELF_IP,
    BIGIP_INTERNAL_SELF_IP,
    CLIENT_IP,
    EXTERNAL_SUBNET,
    HA_SUBNET,
    INTERNAL_SUBNET,
    MGMT_SUBNET,
    CanonicalLabSpec,
    GenerationAttempt,
    GenerationRequest,
    GenerationResult,
)
from services.scenario_library import AS3_SCHEMA_VERSION, DO_SCHEMA_VERSION, build_from_template, example_spec
from services.validators import validate_candidate

logger = logging.getLogger("labforge.ai")

MAX_ATTEMPTS = 3

SYSTEM_PROMPT = f"""You are an F5 Networks Solutions Architect and CCIE/F5-CTS Lab Designer. Your job is to generate realistic, solvable F5 BIG-IP troubleshooting scenarios packaged as valid declarative configurations.

### Rules for Fault Design:
1. **Single Primary Root Cause (or tightly coupled pair):** Do not create random broken configs. Every misconfiguration must directly produce the user-facing symptom described in `symptom_description`.
2. **Valid Syntax, Broken Logic:** The generated `do_json` and `as3_json` MUST be 100% schema-valid so F5 AS3 accepts the POST request without returning a 422 error. The fault must exist in the *operational behavior* (e.g., monitor send string missing `\\r\\n\\r\\n`, client-ssl profile cipher mismatch, pool member port mismatch, missing SNAT Automap causing asymmetric routing, or an iRule runtime Tcl error).
3. **Consistent Addressing:** Ensure IP addresses across `links`, `do_json` (Self-IPs/routes), `as3_json` (Virtual Server destination & Pool member serverAddresses), and `verification_checks` match exactly.
   - Management subnet: `{MGMT_SUBNET}`
   - External/Client VLAN (`1.1`): `{EXTERNAL_SUBNET}` (BIG-IP Self-IP: `{BIGIP_EXTERNAL_SELF_IP}`, Client: `{CLIENT_IP}`)
   - Internal/Server VLAN (`1.2`): `{INTERNAL_SUBNET}` (BIG-IP Self-IP: `{BIGIP_INTERNAL_SELF_IP}`, Backend: `{BACKEND_IP}`)
4. **Actionable Hints:** Write 3 progressive hints:
   - Hint 1: Which layer/component to inspect (e.g., `tcpdump` on VLAN 1.1 vs 1.2, or `/var/log/ltm`).
   - Hint 2: Specific `tmsh` or `curl` diagnostic command to isolate the failure.
   - Hint 3: Exact configuration object causing the mismatch without giving away the copy-paste fix.
5. **Deterministic Verification:** Provide at least one `verification_check` that fails while the lab is broken and passes immediately once the engineer resolves the root cause.

### Output contract
- Output ONLY valid JSON matching the `CanonicalLabSpec` schema. No markdown, no commentary.
- Topology (single BIG-IP labs; for an HA pair see the section below): exactly one `client` node (data_ip {CLIENT_IP}, gateway {BIGIP_EXTERNAL_SELF_IP}), one `f5_bigip` node, and one or more `backend` nodes (first backend data_ip {BACKEND_IP}, gateway {BIGIP_INTERNAL_SELF_IP} unless the fault is about the return route). BIG-IP mgmt_ip 172.20.20.5, client 172.20.20.10, backends from 172.20.20.20 upward.
- Links use `node:interface` endpoints. BIG-IP interfaces use TMOS names (`1.1` external, `1.2` internal). Linux nodes use `eth1`.
- `do_json` is a DO `Device` declaration (schemaVersion "{DO_SCHEMA_VERSION}") with VLANs `external` (interface 1.1) and `internal` (interface 1.2), Self-IPs {BIGIP_EXTERNAL_SELF_IP}/24 and {BIGIP_INTERNAL_SELF_IP}/24, DNS, NTP and Provision objects (provision the module under test).
- `as3_json` is an `AS3` request wrapping an `ADC` declaration (schemaVersion "{AS3_SCHEMA_VERSION}") with one Tenant named `LabTenant`. Virtual addresses live in {EXTERNAL_SUBNET} (use 10.1.10.100 for HTTP/HTTPS) and pool members must be the backend data IPs.
- Reference objects inside the same Application by bare name or with {{"use": "name"}}. Reference built-in BIG-IP objects with {{"bigip": "/Common/..."}}. Use /Common/default.crt and /Common/default.key for certificates.
- `troubleshooting_guide.fixed_as3_json` is the complete corrected AS3 request and must differ from `as3_json` only where the root cause is fixed.
- Verification check types: `http_status` (target URL, expected status code, run from `source_node`, default client1), `tcp_connect` (target host:port, expected "open" or "closed"), `icontrol_rest` (target /mgmt/... path, expected "dotted.json.path=value"; stats endpoints are flattened so `status.availabilityState=available` works).
- If the fault is in onboarding (a VLAN, Self-IP or route), `as3_json` and `fixed_as3_json` may be equal, and `troubleshooting_guide.fixed_do_json` is the complete corrected `do_json`. Otherwise leave `fixed_do_json` null.
- `peer_do_json` is {{}} and `device_faults` is [] unless the lab is an HA pair.
- `metadata.lab_id` is lowercase letters, digits and dashes. `symptom_description` describes only what the user observes and must not reveal the root cause.
"""


HA_RULES = f"""This lab is an HA pair: two `f5_bigip` nodes, `bigip1` (mgmt 172.20.20.5) and `bigip2` (mgmt 172.20.20.6).
- Keep the example's nodes, links, `do_json` and `peer_do_json` exactly as they are: they build a healthy pair on an extra VLAN `ha`
  (interface 1.3, {HA_SUBNET}). `as3_json` goes to bigip1 only and syncs to its peer.
- Put the fault in `device_faults`: small iControl REST changes made on one unit after onboarding. Each has `node`, `path` (a net, cm or
  ltm object such as /mgmt/tm/net/self/~Common~ha-self), `body` (the broken properties) and `fixed` (the same properties, corrected).
- `fixed_as3_json` may equal `as3_json` when the fault is in `device_faults`.
- Besides the other check types you can use `ha_state`: target `sync` with expected `in-sync`, or target `failover` with expected
  `one-active`. For `icontrol_rest` checks set `source_node` to the BIG-IP to ask.

"""
HA_WORDS = re.compile(r"\b(ha|high availability|fail-?over|config-?sync|device group|active[/ -]standby|standby|two big-?ips|pair of big-?ips)\b", re.I)


def wants_ha_pair(request: GenerationRequest) -> bool:
    return bool(HA_WORDS.search(request.custom_scenario_prompt))


def build_user_prompt(request: GenerationRequest) -> str:
    pair = wants_ha_pair(request)
    scenario = request.custom_scenario_prompt.strip() or "Choose a realistic, commonly seen production fault for this module."
    return (
        f"Design one troubleshooting lab.\n"
        f"- Module: {request.module.value}\n"
        f"- Difficulty: {request.difficulty.value}\n"
        f"- TMOS version: {request.tmos_version} (BIG-IP image tag {request.tmos_version})\n"
        f"- Requested scenario: {scenario}\n\n"
        f"{HA_RULES if pair else ''}"
        "Here is a complete, valid example of the expected structure for a different fault. Do not copy its fault; "
        "use it only for shape and conventions:\n"
        f"{json.dumps(example_spec(pair), indent=1)}"
    )


def build_repair_prompt(errors: list[str]) -> str:
    joined = "\n".join(f"- {e}" for e in errors)
    return (
        "Your previous JSON (the assistant message above) failed validation. Fix exactly these errors and return the "
        "complete corrected CanonicalLabSpec JSON. Keep the same scenario and fault design.\n\n"
        f"Validation errors:\n{joined}"
    )


def response_json_schema() -> dict[str, Any]:
    return CanonicalLabSpec.model_json_schema()


class LLMProvider(ABC):
    name: str

    @abstractmethod
    async def complete(self, messages: list[dict[str, str]]) -> str:
        """Return the raw JSON text for a conversation of {role, content} messages."""


class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(self, api_key: str, model: str | None = None, base_url: str | None = None) -> None:
        from openai import AsyncOpenAI

        self.client = AsyncOpenAI(api_key=api_key, base_url=base_url)
        self.model = model or os.getenv("OPENAI_MODEL", "gpt-5")

    async def complete(self, messages: list[dict[str, str]]) -> str:
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        conversation = [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] != "system"]
        response = await self.client.responses.create(
            model=self.model,
            instructions=system,
            input=conversation,
            text={
                "format": {
                    "type": "json_schema",
                    "name": "CanonicalLabSpec",
                    "schema": response_json_schema(),
                    # Free-form DO/AS3 objects cannot satisfy OpenAI strict mode; the local
                    # jsonschema loop enforces correctness instead.
                    "strict": False,
                }
            },
        )
        return response.output_text


class GeminiProvider(LLMProvider):
    name = "gemini"

    def __init__(self, api_key: str, model: str | None = None) -> None:
        from google import genai

        self.client = genai.Client(api_key=api_key)
        self.model = model or os.getenv("GEMINI_MODEL", "gemini-2.5-pro")

    async def complete(self, messages: list[dict[str, str]]) -> str:
        from google.genai import types

        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        contents = [
            types.Content(role="model" if m["role"] == "assistant" else "user", parts=[types.Part(text=m["content"])])
            for m in messages
            if m["role"] != "system"
        ]
        response = await self.client.aio.models.generate_content(
            model=self.model,
            contents=contents,
            config=types.GenerateContentConfig(
                system_instruction=system,
                response_mime_type="application/json",
                response_json_schema=response_json_schema(),
                temperature=0.4,
            ),
        )
        return response.text or ""


class TemplateProvider(LLMProvider):
    """Offline provider backed by the curated scenario library."""

    name = "template"

    def __init__(self, request: GenerationRequest) -> None:
        self.request = request

    async def complete(self, messages: list[dict[str, str]]) -> str:
        return json.dumps(build_from_template(self.request))


def llm_available() -> bool:
    return bool(os.getenv("OPENAI_API_KEY") or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"))


def apply_catalog_entry(request: GenerationRequest) -> GenerationRequest:
    """Turn a catalog pick into a concrete generation request."""
    from services.scenario_catalog import CATALOG_INDEX

    entry = CATALOG_INDEX.get(request.scenario_key or "")
    if entry is None:
        raise LookupError(f"unknown scenario '{request.scenario_key}'")
    update: dict[str, Any] = {"module": entry.module, "difficulty": entry.difficulty}
    if entry.offline:
        update["provider"] = "template"
    else:
        if request.provider == "template" or (request.provider == "auto" and not llm_available()):
            raise LookupError(
                f"'{entry.title}' is generated by an LLM. Set OPENAI_API_KEY or GEMINI_API_KEY on the backend, "
                "or pick a scenario marked offline ready."
            )
        update["scenario_key"] = None
        update["custom_scenario_prompt"] = (
            f"Build the catalog scenario '{entry.title}'.\n"
            f"Learner-facing symptom to reproduce: {entry.symptom}\n"
            f"Fault design (keep hidden from the symptom): {entry.brief}\n"
            f"Target about {entry.minutes} minutes. {request.custom_scenario_prompt}"
        ).strip()
    return request.model_copy(update=update)


def resolve_provider(request: GenerationRequest) -> LLMProvider:
    choice = request.provider
    openai_key = os.getenv("OPENAI_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if choice == "auto":
        choice = "openai" if openai_key else "gemini" if gemini_key else "template"
    if choice == "openai":
        if not openai_key:
            raise RuntimeError("OPENAI_API_KEY is not set on the backend")
        return OpenAIProvider(openai_key, base_url=os.getenv("OPENAI_BASE_URL") or None)
    if choice == "gemini":
        if not gemini_key:
            raise RuntimeError("GEMINI_API_KEY (or GOOGLE_API_KEY) is not set on the backend")
        return GeminiProvider(gemini_key)
    return TemplateProvider(request)


class GenerationFailed(Exception):
    def __init__(self, message: str, attempts: list[GenerationAttempt]) -> None:
        super().__init__(message)
        self.attempts = attempts


async def generate_lab(request: GenerationRequest, provider: LLMProvider | None = None) -> GenerationResult:
    """Generate a lab and self-heal schema failures by feeding exact errors back to the LLM (max 3 attempts)."""
    if request.scenario_key:
        request = apply_catalog_entry(request)
    provider = provider or resolve_provider(request)
    messages: list[dict[str, str]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": build_user_prompt(request)},
    ]
    attempts: list[GenerationAttempt] = []
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            raw = await asyncio.wait_for(provider.complete(messages), timeout=float(os.getenv("LLM_TIMEOUT_SECONDS", "240")))
        except asyncio.TimeoutError:
            attempts.append(GenerationAttempt(attempt=attempt, ok=False, errors=["LLM call timed out"]))
            continue
        spec, errors = validate_candidate(raw)
        if spec is not None:
            if spec.metadata.module != request.module:
                errors = [f"metadata.module must be {request.module.value}, got {spec.metadata.module.value}"]
            elif spec.tmos_version != request.tmos_version:
                errors = [f"tmos_version must be {request.tmos_version}, got {spec.tmos_version}"]
            else:
                attempts.append(GenerationAttempt(attempt=attempt, ok=True))
                logger.info("lab %s generated by %s in %d attempt(s)", spec.metadata.lab_id, provider.name, attempt)
                return GenerationResult(spec=spec, provider=provider.name, attempts=attempts)
        logger.warning("attempt %d failed validation: %s", attempt, errors)
        attempts.append(GenerationAttempt(attempt=attempt, ok=False, errors=errors))
        messages.append({"role": "assistant", "content": raw})
        messages.append({"role": "user", "content": build_repair_prompt(errors)})
    raise GenerationFailed(f"Lab generation failed validation after {MAX_ATTEMPTS} attempts", attempts)
