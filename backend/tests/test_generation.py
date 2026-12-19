import copy
import json

import pytest

from models.lab_spec import CanonicalLabSpec, Difficulty, GenerationRequest, Module
from services.ai_generator import (
    MAX_ATTEMPTS,
    SYSTEM_PROMPT,
    GenerationFailed,
    LLMProvider,
    generate_lab,
    resolve_provider,
)
from services.scenario_library import SCENARIOS, build_from_template, pick_scenario
from services.validators import consistency_errors, validate_candidate, validate_payload


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.key)
def test_every_template_scenario_is_valid(scenario):
    spec, errors = validate_candidate(scenario.build(f"{scenario.key}-abc123", "17.5.1"))
    assert errors == []
    assert isinstance(spec, CanonicalLabSpec)
    validate_payload("as3", spec.f5_payloads.as3_json)
    validate_payload("do", spec.f5_payloads.do_json)


def test_prompt_embeds_addressing_rules():
    for needle in ("172.20.20.0/24", "10.1.10.0/24", "10.1.20.0/24", "10.1.10.245", "10.1.20.245", "Single Primary Root Cause", "Output ONLY valid JSON"):
        assert needle in SYSTEM_PROMPT


def test_preset_keywords_pick_matching_scenario():
    req = GenerationRequest(module=Module.LTM, difficulty=Difficulty.BEGINNER, custom_scenario_prompt="SSL handshake failure after cipher change")
    assert pick_scenario(req).key == "ssl-cipher"
    req = GenerationRequest(module=Module.LTM, custom_scenario_prompt="Asymmetric routing")
    assert pick_scenario(req).key == "asym-routing"


def test_template_without_module_raises_helpful_error(monkeypatch):
    from services import scenario_library

    monkeypatch.setattr(scenario_library, "SCENARIOS", [s for s in scenario_library.SCENARIOS if s.module != Module.APM])
    with pytest.raises(LookupError, match="OPENAI_API_KEY"):
        build_from_template(GenerationRequest(module=Module.APM))


def test_auto_provider_falls_back_to_template():
    assert resolve_provider(GenerationRequest()).name == "template"


def test_consistency_catches_wrong_pool_member():
    raw = SCENARIOS[0].build("monitor-send-abc123", "17.5.1")
    bad = copy.deepcopy(raw)
    app = bad["f5_payloads"]["as3_json"]["declaration"]["LabTenant"]["Web_App"]
    app["web_pool"]["members"][0]["serverAddresses"] = ["10.1.20.99"]
    spec, errors = validate_candidate(bad)
    assert spec is None
    assert any("10.1.20.99" in e for e in errors)


def test_schema_error_is_specific():
    raw = SCENARIOS[1].build("pool-port-abc123", "17.5.1")
    raw["f5_payloads"]["as3_json"]["declaration"]["LabTenant"]["Shop_App"]["shop_pool"]["members"][0]["servicePort"] = "80"
    _, errors = validate_candidate(raw)
    assert errors == ["as3_json schema error at 'declaration/LabTenant/Shop_App/shop_pool/members/0/servicePort': '80' is not of type 'integer'"]


class ScriptedProvider(LLMProvider):
    name = "scripted"

    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.calls = []

    async def complete(self, messages):
        self.calls.append(copy.deepcopy(messages))
        return self.outputs.pop(0)


async def test_self_healing_loop_repairs_on_second_attempt():
    good = SCENARIOS[1].build("pool-port-abc123", "17.5.1")
    bad = copy.deepcopy(good)
    bad["f5_payloads"]["do_json"]["Common"]["external-self"]["address"] = "10.1.10.245"
    provider = ScriptedProvider([json.dumps(bad), json.dumps(good)])
    result = await generate_lab(GenerationRequest(module=Module.LTM, tmos_version="17.5.1"), provider)
    assert [a.ok for a in result.attempts] == [False, True]
    repair_message = provider.calls[1][-1]["content"]
    assert "external-self/address" in repair_message
    assert provider.calls[1][-2]["role"] == "assistant"


async def test_self_healing_loop_gives_up_after_three_attempts():
    provider = ScriptedProvider(["{not json"] * MAX_ATTEMPTS)
    with pytest.raises(GenerationFailed) as exc:
        await generate_lab(GenerationRequest(), provider)
    assert len(exc.value.attempts) == MAX_ATTEMPTS
    assert all("not valid JSON" in a.errors[0] for a in exc.value.attempts)


async def test_module_mismatch_is_fed_back():
    dns = SCENARIOS[6].build("dns-port-abc123", "17.5.1")
    ltm = SCENARIOS[1].build("pool-port-abc123", "17.5.1")
    provider = ScriptedProvider([json.dumps(dns), json.dumps(ltm)])
    result = await generate_lab(GenerationRequest(module=Module.LTM), provider)
    assert result.attempts[0].errors == ["metadata.module must be LTM, got DNS"]


def test_public_view_hides_solution():
    spec, _ = validate_candidate(SCENARIOS[0].build("monitor-send-abc123", "17.5.1"))
    public = spec.public_view()
    assert "troubleshooting_guide" not in public
    assert public["hint_count"] == 3
