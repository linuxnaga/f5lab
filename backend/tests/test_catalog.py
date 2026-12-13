import json

import pytest
from fastapi.testclient import TestClient

from main import app
from models.lab_spec import GenerationRequest, Module
from services.ai_generator import LLMProvider, generate_lab
from services.scenario_catalog import CATALOG, CATALOG_INDEX
from services.scenario_library import SCENARIO_INDEX, SCENARIOS


def test_at_least_twenty_scenarios_per_module():
    for module in Module:
        count = sum(1 for e in CATALOG if e.module == module)
        assert count >= 20, f"{module.value} has only {count} scenarios"


def test_catalog_keys_unique_and_templates_wired():
    assert len(CATALOG_INDEX) == len(CATALOG)
    for entry in CATALOG:
        if entry.offline:
            assert entry.key in SCENARIO_INDEX, entry.key
            assert SCENARIO_INDEX[entry.key].module == entry.module
        else:
            assert entry.brief and len(entry.brief) > 30
    for scenario in SCENARIOS:
        assert scenario.key in CATALOG_INDEX and CATALOG_INDEX[scenario.key].offline


def test_public_catalog_hides_brief():
    with TestClient(app) as client:
        body = client.get("/api/scenarios").json()
    assert body["llm_available"] is False
    assert len(body["scenarios"]) == len(CATALOG)
    assert all("brief" not in s for s in body["scenarios"])


@pytest.mark.parametrize("key", [e.key for e in CATALOG if e.offline])
async def test_offline_catalog_pick_builds_that_scenario(key):
    result = await generate_lab(GenerationRequest(scenario_key=key, module=Module.APM))
    assert result.spec.metadata.lab_id.startswith(key + "-")
    assert result.spec.metadata.module == CATALOG_INDEX[key].module
    assert result.provider == "template"


def test_llm_scenario_without_key_is_refused():
    with TestClient(app) as client:
        resp = client.post("/api/labs/generate", json={"scenario_key": "apm-deny-ending"})
    assert resp.status_code == 400
    assert "OPENAI_API_KEY" in resp.json()["detail"]


class CapturingProvider(LLMProvider):
    name = "capture"

    def __init__(self):
        self.messages = None

    async def complete(self, messages):
        self.messages = messages
        return json.dumps(SCENARIO_INDEX["pool-port"].build("pool-port-abc123", "17.5.1"))


async def test_llm_scenario_sends_brief_to_model(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test")
    provider = CapturingProvider()
    result = await generate_lab(GenerationRequest(scenario_key="connection-limit"), provider)
    prompt = provider.messages[1]["content"]
    assert "connectionLimit is set to 1" in prompt
    assert "Difficulty: Intermediate" in prompt
    assert result.attempts[-1].ok
