"""Ask VYREX: plain questions, answered only from rows in the database (see app/ask)."""
from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from ..ask import intents, service

router = APIRouter(tags=["ask"])


class AskIn(BaseModel):
    question: str = Field(min_length=1, max_length=2000)


@router.post("/ask", summary="A plain question, an answer in which every line cites its row")
async def ask(body: AskIn, request: Request) -> dict:
    return await service.ask(body.question, getattr(request.state, "principal", None))


@router.get("/ask/questions", summary="The questions Ask VYREX can answer")
async def questions() -> list[dict]:
    return [{"intent": i.name, "example": i.example, "source": i.endpoint} for i in intents.INTENTS]
