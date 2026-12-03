"""Chat and conversation endpoints."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse

from app.api.deps import Container, error_status, get_container, get_principal
from app.schemas.api import ChatRequest, ChatResponse
from app.security.authorization import Principal

router = APIRouter(prefix="/api/v1", tags=["chat"])
log = logging.getLogger("nusumma.api")


@router.post("/chat", response_model=ChatResponse)
async def chat(
    req: ChatRequest,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> ChatResponse:
    return await c.orchestrator.chat(principal, req)


def _sse(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str, ensure_ascii=False)}\n\n"


@router.post("/chat/stream")
async def chat_stream(
    req: ChatRequest,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> StreamingResponse:
    """Server-Sent Events: ``status``, ``plan``, ``query`` progress events, then
    ``final`` (a ChatResponse) or ``error``."""
    # Fail fast with a proper HTTP status for authorization problems.
    c.authorizer.resolve_organization(principal, req.context.organization)

    queue: asyncio.Queue[tuple[str, Any] | None] = asyncio.Queue()

    async def emit(event: str, data: dict[str, Any]) -> None:
        await queue.put((event, data))

    async def run() -> None:
        try:
            resp = await c.orchestrator.chat(principal, req, emit)
            await queue.put(("final", resp.model_dump(mode="json")))
        except Exception as e:  # noqa: BLE001
            status, detail, _ = error_status(e)
            if status == 500:
                log.exception("chat stream failed")
            await queue.put(("error", {"status": status, "detail": detail}))
        finally:
            await queue.put(None)

    # The task runs to completion even if the client disconnects, so the
    # conversation and audit records are always written.
    task = asyncio.create_task(run())

    async def events():
        yield ": stream-open\n\n"
        while (item := await queue.get()) is not None:
            yield _sse(*item)
        await task

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/conversations")
async def list_conversations(
    limit: int = Query(50, ge=1, le=200),
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> list[dict[str, Any]]:
    return c.conversations.list(principal.user_id, limit)


@router.get("/conversations/{conversation_id}")
async def get_conversation(
    conversation_id: str,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> dict[str, Any]:
    return c.conversations.get(conversation_id, principal.user_id)


@router.delete("/conversations/{conversation_id}", status_code=204)
async def delete_conversation(
    conversation_id: str,
    principal: Principal = Depends(get_principal),
    c: Container = Depends(get_container),
) -> None:
    c.conversations.delete(conversation_id, principal.user_id)
