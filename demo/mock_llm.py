"""A fake model provider (OpenAI and Anthropic shapes) for tests and the demo.

It answers by quoting back what it received, so you can see exactly what the
model saw: placeholders, never the real Aadhaar or PAN. With "stream": true it
sends the reply in 3-character chunks, which deliberately splits placeholders
like "<PAN_1>" across events.
"""
from __future__ import annotations

import json

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

app = FastAPI()
SEEN: list[dict] = []  # bodies the "model" received, for assertions


def _last_user_text(messages: list) -> str:
    for m in reversed(messages or []):
        c = m.get("content")
        if isinstance(c, str):
            return c
        if isinstance(c, list):
            return " ".join(b.get("text", "") for b in c if isinstance(b, dict))
    return ""


def _reply(text: str) -> str:
    return f"I received: {text}"


def _chunks(s: str, n: int = 3):
    return [s[i:i + n] for i in range(0, len(s), n)]


@app.post("/v1/chat/completions")
async def openai_chat(request: Request):
    body = await request.json()
    SEEN.append({"auth": request.headers.get("authorization"), "body": body})
    reply = _reply(_last_user_text(body.get("messages")))
    if not body.get("stream"):
        return JSONResponse({"id": "chatcmpl-1", "object": "chat.completion", "model": body.get("model"),
                             "choices": [{"index": 0, "message": {"role": "assistant", "content": reply},
                                          "finish_reason": "stop"}]})

    def gen():
        for part in _chunks(reply):
            ev = {"id": "c1", "object": "chat.completion.chunk", "model": body.get("model"),
                  "choices": [{"index": 0, "delta": {"content": part}, "finish_reason": None}]}
            yield f"data: {json.dumps(ev)}\n\n"
        yield 'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
        yield "data: [DONE]\n\n"
    return StreamingResponse(gen(), media_type="text/event-stream")


@app.post("/v1/messages")
async def anthropic_messages(request: Request):
    body = await request.json()
    SEEN.append({"auth": request.headers.get("x-api-key"), "body": body})
    reply = _reply(_last_user_text(body.get("messages")))
    if not body.get("stream"):
        return JSONResponse({"id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model"),
                             "content": [{"type": "text", "text": reply}], "stop_reason": "end_turn",
                             "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 20}})

    def gen():
        start = {"type": "message_start", "message": {
            "id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model"), "content": [],
            "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 0}}}
        yield f"event: message_start\ndata: {json.dumps(start)}\n\n"
        yield 'event: content_block_start\ndata: {"type":"content_block_start","index":0,' \
              '"content_block":{"type":"text","text":""}}\n\n'
        for part in _chunks(reply):
            ev = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": part}}
            yield f"event: content_block_delta\ndata: {json.dumps(ev)}\n\n"
        yield 'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
        yield 'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn",' \
              '"stop_sequence":null},"usage":{"output_tokens":20}}\n\n'
        yield 'event: message_stop\ndata: {"type":"message_stop"}\n\n'
    return StreamingResponse(gen(), media_type="text/event-stream")
