import os
import socket

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
import psycopg

socket.setdefaulttimeout(5)

DATABASE_URL = os.environ.get("MY_DATABASE_URL") or os.environ.get("DATABASE_URL")

app = FastAPI()


class ActivateRequest(BaseModel):
    key: str
    machine_id: str


class ValidateRequest(BaseModel):
    key: str
    machine_id: str


def get_conn():
    if not DATABASE_URL:
        raise RuntimeError("Missing MY_DATABASE_URL or DATABASE_URL")
    return psycopg.connect(DATABASE_URL, connect_timeout=5)


@app.get("/")
def root():
    return {"ok": True, "service": "behrforce-license-server"}


@app.post("/activate")
def activate(req: ActivateRequest, request: Request):
    ip = request.headers.get("x-forwarded-for", request.client.host)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "select key, status, expires_at, max_activations from licenses where key = %s",
                (req.key,)
            )
            row = cur.fetchone()

            if not row:
                raise HTTPException(status_code=404, detail="Invalid key")

            key, status, expires_at, max_activations = row

            if status != "active":
                raise HTTPException(status_code=403, detail="Key disabled")

            if expires_at is not None:
                cur.execute("select now()")
                now = cur.fetchone()[0]
                if expires_at <= now:
                    raise HTTPException(status_code=403, detail="Key expired")

            cur.execute(
                "select count(*) from activations where license_key = %s",
                (req.key,)
            )
            activation_count = cur.fetchone()[0]

            cur.execute(
                "select id from activations where license_key = %s and machine_id = %s",
                (req.key, req.machine_id)
            )
            existing = cur.fetchone()

            if existing is None and activation_count >= max_activations:
                raise HTTPException(status_code=403, detail="Activation limit reached")

            if existing is None:
                cur.execute(
                    """
                    insert into activations (license_key, machine_id, last_ip, last_seen)
                    values (%s, %s, %s, now())
                    """,
                    (req.key, req.machine_id, ip)
                )

                cur.execute(
                    """
                    update licenses
                    set expires_at = coalesce(expires_at, now() + interval '7 days')
                    where key = %s
                    returning expires_at
                    """,
                    (req.key,)
                )
                expires_at = cur.fetchone()[0]
            else:
                cur.execute(
                    """
                    update activations
                    set last_seen = now(), last_ip = %s
                    where license_key = %s and machine_id = %s
                    """,
                    (ip, req.key, req.machine_id)
                )

                cur.execute(
                    "select expires_at from licenses where key = %s",
                    (req.key,)
                )
                expires_at = cur.fetchone()[0]

            conn.commit()
            return {"valid": True, "expires_at": expires_at.isoformat()}


@app.post("/validate")
def validate(req: ValidateRequest, request: Request):
    ip = request.headers.get("x-forwarded-for", request.client.host)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                select l.status, l.expires_at
                from licenses l
                join activations a on a.license_key = l.key
                where l.key = %s and a.machine_id = %s
                """,
                (req.key, req.machine_id)
            )
            row = cur.fetchone()

            if not row:
                raise HTTPException(status_code=404, detail="Not activated on this device")

            status, expires_at = row

            if status != "active":
                raise HTTPException(status_code=403, detail="Key disabled")

            cur.execute("select now()")
            now = cur.fetchone()[0]

            if expires_at is None or expires_at <= now:
                raise HTTPException(status_code=403, detail="Key expired")

            cur.execute(
                """
                update activations
                set last_seen = now(), last_ip = %s
                where license_key = %s and machine_id = %s
                """,
                (ip, req.key, req.machine_id)
            )
            conn.commit()

            return {"valid": True, "expires_at": expires_at.isoformat()}
