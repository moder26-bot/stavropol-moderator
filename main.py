import ssl
import certifi
import os
import re
import hmac
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Request, HTTPException

app = FastAPI()

MAX_API = "https://platform-api2.max.ru"
BOT_TOKEN = os.getenv("MAX_BOT_TOKEN", "")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")

BLOCKLIST_FILE = Path("blocked_links.txt")


def load_blocklist():
    if not BLOCKLIST_FILE.exists():
        return []

    return [
        line.strip().lower()
        for line in BLOCKLIST_FILE.read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip() and not line.startswith("#")
    ]


def extract_urls(message):
    body = message.get("body") or {}
    text = body.get("text") or ""
    urls = re.findall(r"https?://[^\s<>()]+", text)

    for attachment in body.get("attachments") or []:
        payload = attachment.get("payload") or {}
        url = payload.get("url")
        if url:
            urls.append(url)

    return urls


def is_blocked(url):
    parsed = urlparse(url.lower())
    host = (parsed.hostname or "").removeprefix("www.")
    full_url = url.lower().rstrip("/")

    for rule in load_blocklist():
        rule = rule.lower().rstrip("/")

        if rule.startswith("http://") or rule.startswith("https://"):
            if full_url.startswith(rule):
                return True
        elif host == rule or host.endswith("." + rule):
            return True

    return False


async def delete_message(message_id):
    if not BOT_TOKEN:
        raise RuntimeError("MAX_BOT_TOKEN не настроен")

    async with httpx.AsyncClient(
    timeout=20,
    verify=ssl.create_default_context(),
    trust_env=False,
) as client:
    
        response = await client.delete(
            f"{MAX_API}/messages",
            params={"message_id": message_id},
            headers={"Authorization": BOT_TOKEN}
        )
        response.raise_for_status()
        result = response.json()

        if result.get("success") is False:
            raise RuntimeError(str(result))

    


@app.get("/")
async def home():
    return {"status": "Страж Объявлений работает"}


@app.post("/webhook")
async def webhook(request: Request):
    secret = request.headers.get("X-Max-Bot-Api-Secret", "")

    if not WEBHOOK_SECRET or not hmac.compare_digest(
        secret, WEBHOOK_SECRET
    ):
        raise HTTPException(status_code=401)

    update = await request.json()

    if update.get("update_type") != "message_created":
        return {"ok": True}

    message = update.get("message") or {}
    body = message.get("body") or {}
    message_id = body.get("mid")

    if not message_id:
        return {"ok": True}

    for url in extract_urls(message):
        if is_blocked(url):
            await delete_message(message_id)
            break

    return {"ok": True} 
@app.on_event("startup")
async def register_max_webhook():
    if not BOT_TOKEN or not WEBHOOK_SECRET:
        print("ОШИБКА: нет токена или секрета MAX")
        return

    url = "https://stavropol-moderator.onrender.com/webhook"

    payload = {
        "url": url,
        "update_types": ["message_created"],
        "secret": WEBHOOK_SECRET
    }
         try:
            async with httpx.AsyncClient(
                timeout=20,
                verify=ssl.create_default_context(
                    cafile=certifi.where()
                ),
                trust_env=False
            ) as client:

                response = await client.post(
                    f"{MAX_API}/subscriptions",
                    json=payload,
                    headers={"Authorization": BOT_TOKEN}
                )

                print("Регистрация MAX:", response.status_code)
                print("Ответ MAX:", response.text)

        except Exception as e:
            print(
                "ОШИБКА РЕГИСТРАЦИИ WEBHOOK MAX:",
                type(e).__name__,
                str(e)
            )   
