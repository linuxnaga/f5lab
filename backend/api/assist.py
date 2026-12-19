"""Routes that use an AI provider, and the catalog of labs you kept."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api.routes import _lab_payload, _not_in_exam, _record, generate
from models.lab_spec import Difficulty, GenerationRequest, Module
from services import ask, exams, incident, learners, llm, tutor
from services.lab_store import LabRecord, store
from services.llm import LLMError
from services.own_catalog import catalog

router = APIRouter(prefix="/api", dependencies=[Depends(learners.set_learner)])
QUESTIONS, EXPLANATIONS = 40, 10  # per lab: every one costs money


def _ai(record: LabRecord, what: str) -> llm.LLMProvider:
    _not_in_exam(record, f"{what} is off")
    try:
        return llm.make()
    except LLMError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


class Question(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


@router.post("/labs/{lab_id}/tutor")
async def ask_tutor(lab_id: str, body: Question) -> dict[str, Any]:
    record = _record(lab_id)
    provider = _ai(record, "the tutor")
    asked = sum(t["role"] == "user" for t in record.tutor)
    if asked >= QUESTIONS:
        raise HTTPException(status_code=409, detail=f"you have asked {QUESTIONS} questions about this lab, which is the limit")
    try:
        reply = await tutor.tutor(provider, record, body.text.strip())
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    record.tutor += [{"role": "user", "text": body.text.strip()}, {"role": "assistant", "text": reply}]
    if not record.solved_at:
        record.tutor_used += 1
    store.save(record)
    return {"reply": reply, "asked": asked + 1, "left": QUESTIONS - asked - 1, "lab": _lab_payload(record)}


@router.get("/labs/{lab_id}/tutor")
async def tutor_history(lab_id: str) -> list[dict[str, str]]:
    return [{"role": t["role"], "text": t["text"]} for t in _record(lab_id).tutor]


@router.post("/labs/{lab_id}/explain")
async def explain(lab_id: str, body: Question) -> dict[str, Any]:
    """Judge the learner's explanation in their own words. It does not change the score."""
    record = _record(lab_id)
    provider = _ai(record, "this check")
    if len(body.text.split()) < 5:
        raise HTTPException(status_code=422, detail="explain it in a sentence or two: what is wrong, and how that causes what the users see")
    if record.explanations >= EXPLANATIONS:
        raise HTTPException(status_code=409, detail=f"you have had {EXPLANATIONS} explanations checked for this lab, which is the limit")
    try:
        out = await tutor.judge_reasoning(provider, record, body.text.strip())
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    record.explanations += 1
    store.save(record)
    return out


@router.post("/labs/{lab_id}/debrief")
async def debrief(lab_id: str) -> dict[str, Any]:
    """A review of how the learner worked. Written once and kept."""
    record = _record(lab_id)
    _not_in_exam(record, "the debrief is off")
    exam = exams.exams.get(record.exam_id)
    if not (record.solved_at or record.solution_revealed or (exam and exam.over)):
        raise HTTPException(status_code=409, detail="solve the lab, or reveal its solution, to get a debrief")
    if record.debrief is None:
        try:
            record.debrief = await tutor.debrief(_ai(record, "the debrief"), record)
        except LLMError as exc:
            raise HTTPException(status_code=502, detail=str(exc))
        store.save(record)
    return record.debrief


# ---------------------------------------------------------------------- your own catalog

@router.post("/labs/{lab_id}/keep", dependencies=[Depends(learners.teacher)])
async def keep(lab_id: str) -> dict[str, Any]:
    record = _record(lab_id)
    _not_in_exam(record, "labs cannot be kept")
    try:
        item = catalog.keep(record.spec, record.provider, record.source_key)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return {"key": item["key"], "title": record.spec.metadata.title}


@router.delete("/catalog/{key}", dependencies=[Depends(learners.teacher)])
async def forget(key: str) -> dict[str, bool]:
    if not catalog.forget(key):
        raise HTTPException(status_code=404, detail="no such saved lab")
    return {"deleted": True}


# ---------------------------------------------------------------------- a lab from an incident

class Incident(BaseModel):
    text: str = Field(max_length=incident.MAX_TEXT)
    also: list[str] = Field(default_factory=list, max_length=60, description="More words to replace: people, companies, projects")


class IncidentLab(Incident):
    module: Module = Module.LTM
    difficulty: Difficulty = Difficulty.INTERMEDIATE
    tmos_version: str = Field(default="17.5.1", pattern=r"^\d+\.\d+(\.\d+)*$")
    provider: str = Field(default="auto", pattern="^(auto|openai|gemini|claude|ollama)$")


@router.post("/labs/from-incident/preview")
def preview(body: Incident) -> dict[str, Any]:
    """What would be sent, after names and addresses are replaced. Nothing leaves this server here."""
    text, found = incident.scrub(body.text, body.also)
    return {"text": text, "replaced": found, "counts": incident.summary(found)}


@router.post("/labs/from-incident")
async def lab_from_incident(body: IncidentLab) -> dict[str, Any]:
    """Generate from the text the person has seen. It is scrubbed again here, so that an edit cannot undo it."""
    text, _ = incident.scrub(body.text, body.also)
    try:
        incident.check(text)
        llm.make(body.provider)
    except (ValueError, LLMError) as exc:
        raise HTTPException(status_code=422 if isinstance(exc, ValueError) else 409, detail=str(exc))
    return await generate(GenerationRequest(module=body.module, difficulty=body.difficulty, tmos_version=body.tmos_version, provider=body.provider, custom_scenario_prompt=incident.prompt(text)))  # type: ignore[arg-type]


# ---------------------------------------------------------------------- questions about a config

class Turn(BaseModel):
    question: str = Field(max_length=2000)
    answer: str = Field(max_length=10_000)


class ConfigQuestion(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    config: str = Field(min_length=1, max_length=ask.MAX_CONFIG)
    findings: str = Field(default="", max_length=40_000)
    history: list[Turn] = Field(default_factory=list, max_length=6)


@router.post("/ask-config")
async def ask_config(body: ConfigQuestion) -> dict[str, Any]:
    if not ask.enabled():
        raise HTTPException(status_code=409, detail="questions about configs are switched off on this server (LABFORGE_ASK_CONFIG)")
    try:
        ask.check(body.config + body.question)
        provider = llm.make()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except LLMError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    try:
        return await ask.answer(provider, body.question, body.config, body.findings, [t.model_dump() for t in body.history])
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
