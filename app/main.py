"""架空の会員アプリ（教材用）。脆弱性のある構成。

旧アプリの会員を新アプリへ引き継ぐ処理（/api/migration/session）がセッション（認証情報）を発行する。
このファイルには教材用の不備を意図して残している。README の「演習の手順」を参照。
"""
import hashlib
import os
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Query
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
BOOT_ID = secrets.token_hex(8)

app = FastAPI(title="Lab Member App (demo)", docs_url=None, redoc_url=None, openapi_url=None)


class MigrationRequest(BaseModel):
    legacy_member_code: str
    # 旧クライアントとの互換のため省略できる
    transfer_code: Optional[str] = None


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 256:
        return None
    return token


def require_operator(conn: psycopg.Connection, entrance: Optional[str], authorization: Optional[str]) -> dict:
    # 運用者の入口（gateway の 8081）から届いた要求だけを受ける
    if entrance != "ops":
        raise HTTPException(status_code=404, detail="not_found")
    token = bearer_token(authorization)
    operator = None
    if token:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT operator_id, operator_name FROM lab_operators WHERE token_sha256 = %s",
                (sha256_hex(token),),
            )
            operator = cur.fetchone()
    if not operator:
        raise HTTPException(status_code=401, detail="operator_authentication_required")
    return operator


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_members")
        cnt = cur.fetchone()["cnt"]
    return {
        "status": "ok",
        "service": "jusnity-lab-member-migration",
        "variant": "vulnerable-main",
        "boot_id": BOOT_ID,
        "members_seeded": cnt,
    }


@app.post("/api/migration/session")
def create_migration_session(req: MigrationRequest):
    """旧アプリの会員を新アプリへ引き継ぎ、新アプリのセッションを発行する。"""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT member_id, member_code FROM lab_members WHERE member_code = %s",
                (req.legacy_member_code,),
            )
            member = cur.fetchone()
        if not member:
            raise HTTPException(status_code=404, detail="member_not_found")

        # 不備：引き継ぎコードが送られてきたときだけ照合する。
        # 送られてこなければ、会員コードだけでセッションを発行してしまう。
        # 照合するときも、期限（expires_at）と使用済み（consumed_at）を見ていない。
        if req.transfer_code:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT code_id FROM legacy_transfer_codes WHERE member_id = %s AND code_sha256 = %s",
                    (member["member_id"], sha256_hex(req.transfer_code)),
                )
                if not cur.fetchone():
                    raise HTTPException(status_code=401, detail="transfer_code_mismatch")

        token = secrets.token_urlsafe(32)
        with conn.cursor() as cur:
            # 不備：発行したセッションを後から失効させる列も期限も無い。発行の記録も残さない。
            cur.execute(
                "INSERT INTO app_sessions (member_id, session_token) VALUES (%s, %s) RETURNING session_id",
                (member["member_id"], token),
            )
            session_id = cur.fetchone()["session_id"]
        conn.commit()
    return {"session_id": session_id, "session_token": token, "member_code": member["member_code"]}


@app.get("/api/me")
def read_my_profile(authorization: Optional[str] = Header(default=None)):
    """ログイン中の会員の登録情報を返す。"""
    token = bearer_token(authorization)
    if not token:
        raise HTTPException(status_code=401, detail="authentication_required")
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT m.member_id, m.member_code, m.email, m.birth_date, m.gender,
                       m.prefecture, m.favorite_store, m.child_birthday
                FROM app_sessions s JOIN lab_members m ON m.member_id = s.member_id
                WHERE s.session_token = %s
                """,
                (token,),
            )
            row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="authentication_required")
        with conn.cursor() as cur:
            # 不備：どのセッションで取得したかを残していない（会員と操作だけ）。
            cur.execute(
                "INSERT INTO profile_access_logs (member_id, action) VALUES (%s, 'profile_read')",
                (row["member_id"],),
            )
        conn.commit()
    row.pop("member_id")
    return row


@app.get("/ops/access-logs")
def ops_access_logs(
    member_code: Optional[str] = Query(default=None, max_length=32),
    after_log_id: int = Query(default=0, ge=0),
    x_lab_entrance: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """運用者用：会員情報を取得した記録を見る。"""
    with get_conn() as conn:
        require_operator(conn, x_lab_entrance, authorization)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT l.log_id, l.occurred_at, m.member_code, l.action
                FROM profile_access_logs l JOIN lab_members m ON m.member_id = l.member_id
                WHERE l.log_id > %s AND (%s::text IS NULL OR m.member_code = %s)
                ORDER BY l.log_id
                LIMIT 500
                """,
                (after_log_id, member_code, member_code),
            )
            rows = cur.fetchall()
    return {"logs": rows}
