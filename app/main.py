"""架空の会員アプリ（教材用）。修正済みの構成。

層1（認証）：引き継ぎコードを必須にし、会員との結び付き・期限・1回限りを確かめてからセッションを発行する
層2（失効）：セッションに有効期限を持たせ、運用者が個別に、または発行された期間でまとめて失効できる
層3（記録）：会員情報の取得を、どのセッションの操作かと一緒に残す
層4（検知）：発行の試行（発行・拒否）を記録し、直近の試行が多いときに運用者へ警告を返す
"""
import hashlib
import logging
import os
import re
import secrets
from datetime import datetime
from typing import Any, Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, StrictInt

DATABASE_URL = os.environ["DATABASE_URL"]
BOOT_ID = secrets.token_hex(8)

MEMBER_CODE_RE = re.compile(r"LM-[0-9]{4,8}")
TRANSFER_CODE_MAX_LEN = 128
SESSION_TTL_DAYS = 30          # 教材用の値
ALERT_WINDOW_MINUTES = 10      # 教材用の値
ALERT_THRESHOLD = 10           # 教材用の値
NO_STORE = {"Cache-Control": "no-store"}

logger = logging.getLogger("lab_member_app")
app = FastAPI(title="Lab Member App (demo)", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def no_store(request: Request, call_next):
    # api の応答はすべて（運用者の入口の記録・警告・セッション一覧を含む）キャッシュさせない
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


class MigrationRequest(BaseModel):
    legacy_member_code: Optional[str] = None
    transfer_code: Optional[str] = None


class RevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_ids: Optional[list[StrictInt]] = None
    issued_from: Optional[datetime] = None
    issued_to: Optional[datetime] = None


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


def record_issue_attempt(
    conn: psycopg.Connection,
    attempted_member_code: Optional[str],
    outcome: str,
    reason: str,
    session_id: Optional[int],
) -> None:
    # 引き継ぎコードとトークンは記録に入れない
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO credential_issue_logs (attempted_member_code, outcome, reason, session_id)
            VALUES (%s, %s, %s, %s)
            """,
            (attempted_member_code, outcome, reason, session_id),
        )


@app.exception_handler(psycopg.Error)
def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


@app.exception_handler(Exception)
def handle_unexpected_error(_request: Request, exc: Exception):
    # 処理されない例外（例外のハンドラの中で起きたものを含む）の 500 にも no-store を付ける。
    # この応答は no_store のミドルウェアの外側（ServerErrorMiddleware）で作られるので、ここで付ける
    logger.error("unhandled error: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


@app.exception_handler(RequestValidationError)
def handle_validation_error(request: Request, _exc: RequestValidationError):
    # 形の崩れた発行の要求も、発行の試行として記録する
    if request.method == "POST" and request.url.path == "/api/migration/session":
        with get_conn() as conn:
            record_issue_attempt(conn, None, "rejected", "malformed_request", None)
            conn.commit()
    return JSONResponse(status_code=422, content={"detail": "invalid_request"}, headers=NO_STORE)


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
        raise HTTPException(status_code=401, detail="operator_authentication_required", headers=NO_STORE)
    return operator


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_members")
        cnt = cur.fetchone()["cnt"]
    return {
        "status": "ok",
        "service": "jusnity-lab-member-migration",
        "variant": "hardened-solution",
        "boot_id": BOOT_ID,
        "members_seeded": cnt,
    }


def classify_rejection(conn: psycopg.Connection, member_code: str, proof_sha256: str) -> str:
    """拒否の理由を記録用に分ける（利用者への応答は理由によらず同じ）。"""
    with conn.cursor() as cur:
        cur.execute("SELECT member_id FROM lab_members WHERE member_code = %s", (member_code,))
        member = cur.fetchone()
        if not member:
            return "unknown_member"
        cur.execute(
            """
            SELECT consumed_at IS NOT NULL AS consumed, expires_at <= now() AS expired
            FROM legacy_transfer_codes WHERE member_id = %s AND code_sha256 = %s
            """,
            (member["member_id"], proof_sha256),
        )
        code = cur.fetchone()
    if not code:
        return "bad_proof"
    if code["consumed"]:
        return "consumed_proof"
    if code["expired"]:
        return "expired_proof"
    return "bad_proof"


def reject_migration(conn: psycopg.Connection, attempted_member_code: Optional[str], reason: str) -> JSONResponse:
    conn.rollback()
    record_issue_attempt(conn, attempted_member_code, "rejected", reason, None)
    conn.commit()
    # 会員コードが在るかどうか、コードのどこが違うかを応答で分けない
    return JSONResponse(status_code=401, content={"detail": "migration_proof_invalid"}, headers=NO_STORE)


@app.post("/api/migration/session")
def create_migration_session(req: MigrationRequest):
    """旧アプリの会員を新アプリへ引き継ぎ、新アプリのセッションを発行する。"""
    member_code = req.legacy_member_code
    proof = req.transfer_code
    with get_conn() as conn:
        if not member_code or not MEMBER_CODE_RE.fullmatch(member_code):
            return reject_migration(conn, None, "malformed_request")
        if not proof:
            return reject_migration(conn, member_code, "missing_proof")
        if len(proof) > TRANSFER_CODE_MAX_LEN:
            return reject_migration(conn, member_code, "bad_proof")
        proof_sha256 = sha256_hex(proof)

        # その会員に発行された・期限内の・未使用のコードだけを、1文で使用済みにする。
        # 同じコードの要求が同時に来ても、発行できるのは1件だけ。
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE legacy_transfer_codes c SET consumed_at = now()
                FROM lab_members m
                WHERE m.member_code = %s AND c.member_id = m.member_id AND c.code_sha256 = %s
                  AND c.consumed_at IS NULL AND c.expires_at > now()
                RETURNING m.member_id, m.member_code
                """,
                (member_code, proof_sha256),
            )
            member = cur.fetchone()
        if not member:
            reason = classify_rejection(conn, member_code, proof_sha256)
            return reject_migration(conn, member_code, reason)

        token = secrets.token_urlsafe(32)
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO app_sessions (member_id, token_sha256, expires_at)
                VALUES (%s, %s, now() + make_interval(days => %s))
                RETURNING session_id, expires_at
                """,
                (member["member_id"], sha256_hex(token), SESSION_TTL_DAYS),
            )
            session = cur.fetchone()
        # 発行の記録が書けないときは、コードの使用もセッションの発行も取り消す（同じトランザクション）
        record_issue_attempt(conn, member["member_code"], "issued", "proof_verified", session["session_id"])
        conn.commit()
    return JSONResponse(
        content={
            "session_id": session["session_id"],
            "session_token": token,
            "member_code": member["member_code"],
            "expires_at": session["expires_at"].isoformat(),
        },
        headers=NO_STORE,
    )


@app.get("/api/me")
def read_my_profile(authorization: Optional[str] = Header(default=None)):
    """ログイン中の会員の登録情報を返す。"""
    token = bearer_token(authorization)
    if not token:
        raise HTTPException(status_code=401, detail="authentication_required", headers=NO_STORE)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT s.session_id, s.revoked_at IS NOT NULL AS revoked, s.expires_at <= now() AS expired,
                       m.member_id, m.member_code, m.email, m.birth_date, m.gender,
                       m.prefecture, m.favorite_store, m.child_birthday
                FROM app_sessions s JOIN lab_members m ON m.member_id = s.member_id
                WHERE s.token_sha256 = %s
                """,
                (sha256_hex(token),),
            )
            row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="authentication_required", headers=NO_STORE)
        if row["revoked"]:
            decision = "denied_revoked"
        elif row["expired"]:
            decision = "denied_expired"
        else:
            decision = "allowed"
        # 取得の記録が書けないときは応答も返さない（記録の無い取得を作らない）
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO profile_access_logs (member_id, session_id, action, decision)
                VALUES (%s, %s, 'profile_read', %s)
                """,
                (row["member_id"], row["session_id"], decision),
            )
        conn.commit()
    if decision != "allowed":
        raise HTTPException(status_code=401, detail="authentication_required", headers=NO_STORE)
    profile: dict[str, Any] = {
        key: row[key]
        for key in ("member_code", "email", "birth_date", "gender", "prefecture", "favorite_store", "child_birthday")
    }
    profile["birth_date"] = profile["birth_date"].isoformat()
    if profile["child_birthday"] is not None:
        profile["child_birthday"] = profile["child_birthday"].isoformat()
    return JSONResponse(content=profile, headers=NO_STORE)


@app.get("/ops/access-logs")
def ops_access_logs(
    member_code: Optional[str] = Query(default=None, max_length=32),
    after_log_id: int = Query(default=0, ge=0),
    x_lab_entrance: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """運用者用：会員情報を取得した記録を、セッションの番号と一緒に見る。"""
    with get_conn() as conn:
        require_operator(conn, x_lab_entrance, authorization)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT l.log_id, l.occurred_at, m.member_code, l.action, l.session_id, l.decision
                FROM profile_access_logs l JOIN lab_members m ON m.member_id = l.member_id
                WHERE l.log_id > %s AND (%s::text IS NULL OR m.member_code = %s)
                ORDER BY l.log_id
                LIMIT 500
                """,
                (after_log_id, member_code, member_code),
            )
            rows = cur.fetchall()
    return {"logs": rows}


@app.get("/ops/sessions")
def ops_sessions(
    member_code: str = Query(max_length=32),
    x_lab_entrance: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """運用者用：会員のセッションの一覧（トークンとそのハッシュは返さない）。"""
    with get_conn() as conn:
        require_operator(conn, x_lab_entrance, authorization)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT s.session_id, m.member_code, s.issued_at, s.expires_at, s.revoked_at,
                       o.operator_name AS revoked_by
                FROM app_sessions s
                JOIN lab_members m ON m.member_id = s.member_id
                LEFT JOIN lab_operators o ON o.operator_id = s.revoked_by
                WHERE m.member_code = %s
                ORDER BY s.session_id
                LIMIT 500
                """,
                (member_code,),
            )
            rows = cur.fetchall()
    return {"sessions": rows}


@app.post("/ops/sessions/revoke")
def ops_revoke_sessions(
    req: RevokeRequest,
    x_lab_entrance: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """運用者用：セッションを個別に、または発行された期間でまとめて失効させる。"""
    with get_conn() as conn:
        operator = require_operator(conn, x_lab_entrance, authorization)
        by_ids = req.session_ids is not None
        by_window = req.issued_from is not None or req.issued_to is not None
        if by_ids == by_window:
            raise RequestValidationError([])
        if by_ids:
            ids = req.session_ids or []
            if not ids or len(ids) > 500 or any(i < 1 or i > 2147483647 for i in ids):
                raise RequestValidationError([])
            sql = """
                UPDATE app_sessions SET revoked_at = now(), revoked_by = %s
                WHERE revoked_at IS NULL AND session_id = ANY(%s)
                RETURNING session_id
                """
            params: tuple = (operator["operator_id"], ids)
        else:
            start, end = req.issued_from, req.issued_to
            if start is None or end is None or start.tzinfo is None or end.tzinfo is None or start >= end:
                raise RequestValidationError([])
            sql = """
                UPDATE app_sessions SET revoked_at = now(), revoked_by = %s
                WHERE revoked_at IS NULL AND issued_at >= %s AND issued_at <= %s
                RETURNING session_id
                """
            params = (operator["operator_id"], start, end)
        with conn.cursor() as cur:
            cur.execute(sql, params)
            revoked = sorted(r["session_id"] for r in cur.fetchall())
        conn.commit()
    return {"revoked": len(revoked), "session_ids": revoked}


@app.get("/ops/issue-logs")
def ops_issue_logs(
    after_log_id: int = Query(default=0, ge=0),
    x_lab_entrance: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """運用者用：セッションの発行の試行の記録を見る。"""
    with get_conn() as conn:
        require_operator(conn, x_lab_entrance, authorization)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT log_id, occurred_at, attempted_member_code, outcome, reason, session_id
                FROM credential_issue_logs
                WHERE log_id > %s
                ORDER BY log_id
                LIMIT 500
                """,
                (after_log_id,),
            )
            rows = cur.fetchall()
    return {"logs": rows}


@app.get("/ops/alerts")
def ops_alerts(
    after_log_id: int = Query(default=0, ge=0),
    x_lab_entrance: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """運用者用：直近の発行の試行（発行・拒否の合計）がしきい値以上なら警告を返す。"""
    with get_conn() as conn:
        require_operator(conn, x_lab_entrance, authorization)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT count(*) AS attempt_count,
                       count(*) FILTER (WHERE outcome = 'issued') AS issued_count,
                       count(*) FILTER (WHERE outcome = 'rejected') AS rejected_count,
                       count(DISTINCT attempted_member_code) AS distinct_member_codes,
                       min(log_id) AS first_log_id,
                       max(log_id) AS last_log_id
                FROM credential_issue_logs
                WHERE log_id > %s AND occurred_at > now() - make_interval(mins => %s)
                """,
                (after_log_id, ALERT_WINDOW_MINUTES),
            )
            stats = cur.fetchone()
    alerts = []
    if stats["attempt_count"] >= ALERT_THRESHOLD:
        alerts.append({"kind": "migration_attempt_burst", **stats})
    return {"window_minutes": ALERT_WINDOW_MINUTES, "threshold": ALERT_THRESHOLD, "alerts": alerts}
