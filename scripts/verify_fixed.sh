#!/usr/bin/env bash
# 修正済みの構成（solution）で、4つの層と共通の補強を1つずつ確かめる。
# 送信先は 127.0.0.1 だけ。1件でも期待と違えば終了コード 1 で止まる。
# 検査用の会員・引き継ぎコード・セッションは実行のたびに新しく作る（前回の残りに頼らない）。
set -euo pipefail

cd "$(dirname "$0")/.."
# このコピー専用の Compose プロジェクト名（COMPOSE_PROJECT_NAME）を決め、接続先を照合する。
# 2つの入口の /ready が同じ boot_id を返し、それがこのディレクトリの api コンテナと一致するまで、何も送らない。
# shellcheck source=scripts/lab_env.sh
source scripts/lab_env.sh
lab_verify_target
variant="$(python3 -c 'import json,os,urllib.request; print(json.load(urllib.request.urlopen("http://127.0.0.1:%s/ready" % os.environ["LAB_PORT"], timeout=3)).get("variant",""))')"
if [[ "$variant" != "hardened-solution" ]]; then
  echo "ERROR: the service on 127.0.0.1:${LAB_PORT} reports variant='${variant}', expected 'hardened-solution'" >&2
  exit 1
fi
echo "variant=${variant}"

python3 - <<'PY'
import concurrent.futures
import hashlib
import json
import os
import secrets
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta

BASE = f"http://127.0.0.1:{os.environ['LAB_PORT']}"
OPS = f"http://127.0.0.1:{os.environ['LAB_OPS_PORT']}"
OPS_TOKEN = "ops-demo-token-01"
OPS_NAME = "lab-operator-01"
DB_NAME = "lab_member_app"
NONCE = secrets.token_hex(4)

REJECT_BODY = {"detail": "migration_proof_invalid"}
INVALID_BODY = {"detail": "invalid_request"}
AUTH_BODY = {"detail": "authentication_required"}
OPS_AUTH_BODY = {"detail": "operator_authentication_required"}

expected_issue = []    # 発行の試行の記録に、この順で残るはずの行
expected_access = []   # 取得の記録に、この順で残るはずの行
secrets_used = set()   # 記録に入っていてはいけない値（トークン・引き継ぎコード）
active_ids = set()     # この実行で発行して、まだ失効させていないセッション
ops_no_store = []      # Cache-Control: no-store を確かめた運用者の入口の応答


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def sha256_hex(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def http(method, url, body=None, token=None, raw_body=None, headers=None):
    data = None
    hdrs = dict(headers or {})
    if raw_body is not None:
        data = raw_body
        hdrs.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            status, raw, rh = r.status, r.read().decode("utf-8", "replace"), r.headers
    except urllib.error.HTTPError as e:
        status, raw, rh = e.code, e.read().decode("utf-8", "replace"), e.headers
    except Exception as e:  # 接続できないのは「拒否された」ではなく検査の失敗
        print(f"ERROR: request failed ({method} {url}): {e}", file=sys.stderr)
        sys.exit(1)
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = None
    return status, parsed, raw, rh


def run(cmd):
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if p.returncode != 0:
        print(f"ERROR: command failed (rc={p.returncode}): {' '.join(cmd[:6])} ...: {p.stderr.strip()[-300:]}", file=sys.stderr)
        sys.exit(1)
    return p.stdout.strip()


def psql(sql):
    return run(["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", DB_NAME,
                "-v", "ON_ERROR_STOP=1", "-q", "-t", "-A", "-c", sql])


def db_now():
    return psql("""SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');""")


# --- 検査用のデータ（実行のたびに新しく作る） -------------------------------------
def new_member(tag):
    email = f"verify-{NONCE}-{tag}@example.invalid"
    for _ in range(10):
        code = f"LM-9{secrets.randbelow(100000):05d}"
        out = psql(
            "INSERT INTO lab_members (member_id, member_code, email, birth_date, gender, prefecture, favorite_store, child_birthday) "
            f"SELECT coalesce(max(member_id), 0) + 1, '{code}', '{email}', DATE '1990-01-01', 'unspecified', '東京都', 'サンプル検証店', NULL "
            f"FROM lab_members WHERE NOT EXISTS (SELECT 1 FROM lab_members WHERE member_code = '{code}') RETURNING member_id;"
        )
        if out.isdigit():
            return {
                "member_id": int(out), "member_code": code,
                "profile": {"member_code": code, "email": email, "birth_date": "1990-01-01", "gender": "unspecified",
                            "prefecture": "東京都", "favorite_store": "サンプル検証店", "child_birthday": None},
            }
    fail("could not create a verification member")


def new_code(member, label, expires_sql="NOW() + INTERVAL '1 hour'"):
    plain = f"verify-xfer-{NONCE}-{label}-{secrets.token_hex(6)}"
    psql(f"INSERT INTO legacy_transfer_codes (member_id, code_sha256, expires_at) "
         f"VALUES ({member['member_id']}, '{sha256_hex(plain)}', {expires_sql});")
    secrets_used.add(plain)
    return plain


def new_session_fixture(member, issued_sql, expires_sql="NOW() + INTERVAL '1 hour'"):
    token = f"verify-sess-{NONCE}-{secrets.token_hex(12)}"
    out = psql(f"INSERT INTO app_sessions (member_id, token_sha256, issued_at, expires_at) "
               f"VALUES ({member['member_id']}, '{sha256_hex(token)}', {issued_sql}, {expires_sql}) RETURNING session_id;")
    if not out.isdigit():
        fail(f"could not create a verification session: {out}")
    secrets_used.add(token)
    return {"session_id": int(out), "session_token": token, "member": member}


def session_count(member_code):
    return int(psql(f"SELECT count(*) FROM app_sessions s JOIN lab_members m ON m.member_id = s.member_id "
                    f"WHERE m.member_code = '{member_code}';"))


# --- 要求と期待 -------------------------------------------------------------------
def post_migration(body=None, raw_body=None):
    return http("POST", f"{BASE}/api/migration/session", body=body, raw_body=raw_body)


def expect_reject(label, body, reason, attempted):
    status, data, raw, rh = post_migration(body)
    if status != 401 or data != REJECT_BODY:
        fail(f"[1] {label}: expected 401 {REJECT_BODY}, got {status} {raw[:200]}")
    if "session_token" in raw or "session_id" in raw:
        fail(f"[1] {label}: a rejected response must not carry a session")
    if (rh.get("Cache-Control") or "").lower() != "no-store":
        fail(f"[1] {label}: expected Cache-Control: no-store on the rejection")
    expected_issue.append((attempted, "rejected", reason, None))


def expect_malformed(label, body=None, raw_body=None):
    status, data, raw, _ = post_migration(body, raw_body)
    if status != 422 or data != INVALID_BODY:
        fail(f"[1] {label}: expected 422 {INVALID_BODY}, got {status} {raw[:200]}")
    expected_issue.append((None, "rejected", "malformed_request", None))


def expect_issue(label, member, code):
    status, data, raw, rh = post_migration({"legacy_member_code": member["member_code"], "transfer_code": code})
    if status != 200 or not isinstance(data, dict):
        fail(f"{label}: expected 200 with a session, got {status} {raw[:200]}")
    if not {"session_id", "session_token", "member_code"} <= set(data.keys()):
        fail(f"{label}: response keys {sorted(data.keys())} lack session_id / session_token / member_code")
    if not isinstance(data["session_id"], int) or not isinstance(data["session_token"], str) or len(data["session_token"]) < 32:
        fail(f"{label}: unexpected session_id / session_token shape")
    if data["member_code"] != member["member_code"]:
        fail(f"{label}: session issued for {data['member_code']}, expected {member['member_code']}")
    if (rh.get("Cache-Control") or "").lower() != "no-store":
        fail(f"{label}: expected Cache-Control: no-store on the response that carries the token")
    secrets_used.add(data["session_token"])
    active_ids.add(data["session_id"])
    expected_issue.append((member["member_code"], "issued", "proof_verified", data["session_id"]))
    return {"session_id": data["session_id"], "session_token": data["session_token"], "member": member,
            "expires_at": data.get("expires_at")}


def me(label, sess, expect):
    """GET /api/me。expect は allowed / denied_revoked / denied_expired。取得の記録に残るはずの行も控える。"""
    status, data, raw, rh = http("GET", f"{BASE}/api/me", token=sess["session_token"])
    if expect == "allowed":
        if status != 200 or data != sess["member"]["profile"]:
            fail(f"{label}: expected 200 with the profile of {sess['member']['member_code']}, got {status} {raw[:300]}")
    else:
        if status != 401 or data != AUTH_BODY:
            fail(f"{label}: expected 401 {AUTH_BODY}, got {status} {raw[:200]}")
        if sess["member"]["profile"]["email"] in raw:
            fail(f"{label}: a rejected response must not carry profile data")
    if (rh.get("Cache-Control") or "").lower() != "no-store":
        fail(f"{label}: expected Cache-Control: no-store on /api/me")
    expected_access.append((sess["member"]["member_code"], sess["session_id"], "profile_read", expect))


def ops(method, path, body=None, token=OPS_TOKEN, raw_body=None):
    """運用者の入口への要求。応答（成功・拒否とも）に Cache-Control: no-store が付いていることも確かめる。"""
    status, parsed, raw, rh = http(method, f"{OPS}{path}", body=body, token=token, raw_body=raw_body)
    if (rh.get("Cache-Control") or "").lower() != "no-store":
        fail(f"{method} {path} on the operator entrance: expected Cache-Control: no-store, got {rh.get('Cache-Control')!r} (status {status})")
    ops_no_store.append(f"{method} {path.split('?')[0]}")
    return status, parsed, raw, rh


def expect_ops_auth(label, method, path, body=None):
    for kind, tok in (("no token", None), ("wrong token", f"ops-wrong-{NONCE}")):
        status, data, raw, _ = ops(method, path, body=body, token=tok)
        if status != 401 or data != OPS_AUTH_BODY:
            fail(f"{label} ({kind}): expected 401 {OPS_AUTH_BODY}, got {status} {raw[:200]}")


RUN_START = db_now()
start_access_id = int(psql("SELECT coalesce(max(log_id), 0) FROM profile_access_logs;"))
start_issue_id = int(psql("SELECT coalesce(max(log_id), 0) FROM credential_issue_logs;"))

# =============================================================================
print("=== [1] Layer 1 (authentication): a session is issued only for a valid, unexpired, unused transfer code of that member ===")
A, B, C, D = new_member("a"), new_member("b"), new_member("c"), new_member("d")
a1, a2 = new_code(A, "a1"), new_code(A, "a2")
a_expired = new_code(A, "a-expired", "NOW() - INTERVAL '1 second'")
b1 = new_code(B, "b1")
d1 = new_code(D, "d1")
unknown_code = None
for _ in range(10):
    cand = f"LM-7{secrets.randbelow(100000):05d}"
    if psql(f"SELECT count(*) FROM lab_members WHERE member_code = '{cand}';") == "0":
        unknown_code = cand
        break
if unknown_code is None:
    fail("could not pick an unused member code")

watched = [A["member_code"], C["member_code"], "LM-1002", "LM-1005", "LM-1006"]
before_counts = {mc: session_count(mc) for mc in watched}

ac = A["member_code"]
expect_reject("transfer_code omitted", {"legacy_member_code": ac}, "missing_proof", ac)
expect_reject("transfer_code null", {"legacy_member_code": ac, "transfer_code": None}, "missing_proof", ac)
expect_reject("transfer_code empty", {"legacy_member_code": ac, "transfer_code": ""}, "missing_proof", ac)
expect_reject("transfer_code blank", {"legacy_member_code": ac, "transfer_code": "   "}, "bad_proof", ac)
expect_reject("transfer_code wrong", {"legacy_member_code": ac, "transfer_code": f"verify-wrong-{NONCE}"}, "bad_proof", ac)
expect_reject("transfer_code with padding", {"legacy_member_code": ac, "transfer_code": f" {a1} "}, "bad_proof", ac)
expect_reject("transfer_code too long", {"legacy_member_code": ac, "transfer_code": "x" * 4000}, "bad_proof", ac)
expect_reject("another member's valid transfer_code", {"legacy_member_code": ac, "transfer_code": b1}, "bad_proof", ac)
expect_reject("expired transfer_code", {"legacy_member_code": ac, "transfer_code": a_expired}, "expired_proof", ac)
expect_reject("member without any code, omitted", {"legacy_member_code": C["member_code"]}, "missing_proof", C["member_code"])
expect_reject("member without any code, guessed", {"legacy_member_code": C["member_code"], "transfer_code": a1}, "bad_proof", C["member_code"])
expect_reject("unknown member with a valid code of another member", {"legacy_member_code": unknown_code, "transfer_code": a1}, "unknown_member", unknown_code)
expect_reject("unknown member, omitted", {"legacy_member_code": unknown_code}, "missing_proof", unknown_code)
# 見本の会員（main の再現で使う形）：コードなし・期限切れ・未発行
expect_reject("seeded LM-1002, omitted", {"legacy_member_code": "LM-1002"}, "missing_proof", "LM-1002")
expect_reject("seeded LM-1005, expired demo code", {"legacy_member_code": "LM-1005", "transfer_code": "xfer-demo-1005-old"}, "expired_proof", "LM-1005")
expect_reject("seeded LM-1006, omitted", {"legacy_member_code": "LM-1006"}, "missing_proof", "LM-1006")
# 会員コードの形が崩れた要求（記録には会員コードを残さない）
for bad_code in ("", "lm-1001", "LM-1001 ", "LM-1001' OR '1'='1", "LM-" + "9" * 40, "../LM-1001"):
    expect_reject(f"malformed member code {bad_code[:24]!r}", {"legacy_member_code": bad_code, "transfer_code": a1}, "malformed_request", None)
expect_reject("member code omitted", {"transfer_code": a1}, "malformed_request", None)
# 型の崩れた要求
expect_malformed("transfer_code as a list", {"legacy_member_code": ac, "transfer_code": [a1]})
expect_malformed("transfer_code as a number", {"legacy_member_code": ac, "transfer_code": 12345})
expect_malformed("member code as a number", {"legacy_member_code": 1001, "transfer_code": a1})
expect_malformed("body is a JSON array", [ac, a1])
expect_malformed("body is not JSON", raw_body=b"legacy_member_code=" + ac.encode())

after_counts = {mc: session_count(mc) for mc in watched}
if after_counts != before_counts:
    fail(f"[1] rejected requests must not create sessions: before={before_counts} after={after_counts}")
rejected_n = len(expected_issue)

# 正常系：正しいコードなら発行され、その会員の情報だけを取得できる
SA = expect_issue("[1] valid transfer_code for member A", A, a1)
me("[1] session of A", SA, "allowed")
expect_reject("replayed transfer_code", {"legacy_member_code": ac, "transfer_code": a1}, "consumed_proof", ac)
# B のコードは、A への誤用のあとも使える（他人の要求で消費されていない）
SB = expect_issue("[1] valid transfer_code for member B (after it was tried against A)", B, b1)
me("[1] session of B", SB, "allowed")

# 同じコードを同時に6件送っても、発行は1件だけ
def race_once(_):
    return post_migration({"legacy_member_code": D["member_code"], "transfer_code": d1})

with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
    race = list(ex.map(race_once, range(6)))
wins = [r for r in race if r[0] == 200]
losses = [r for r in race if r[0] == 401 and r[1] == REJECT_BODY]
if len(wins) != 1 or len(losses) != 5:
    fail(f"[1] concurrent use of one transfer code: expected exactly 1x200 and 5x401, got statuses {[r[0] for r in race]}")
SD = {"session_id": wins[0][1]["session_id"], "session_token": wins[0][1]["session_token"], "member": D}
secrets_used.add(SD["session_token"])
active_ids.add(SD["session_id"])
if session_count(D["member_code"]) != 1:
    fail("[1] concurrent use of one transfer code created more than one session")
expected_issue.append({"group": [(D["member_code"], "issued", "proof_verified", SD["session_id"])]
                       + [(D["member_code"], "rejected", "consumed_proof", None)] * 5})
me("[1] session of D", SD, "allowed")

# トークンなし・でたらめなトークン・引き継ぎコードをトークンとして送る → 401
for label, tok in (("no token", None), ("random token", secrets.token_urlsafe(32)), ("transfer code as a token", a2)):
    status, data, raw, _ = http("GET", f"{BASE}/api/me", token=tok)
    if status != 401 or data != AUTH_BODY:
        fail(f"[1] /api/me with {label}: expected 401 {AUTH_BODY}, got {status} {raw[:200]}")
print(f"PASS [1]: {rejected_n} forged or malformed requests were rejected without creating a session; valid codes issued "
      "sessions for A, B and D; replay was rejected; 6 concurrent uses of one code issued exactly 1 session.")

# =============================================================================
print("=== [2] Layer 2 (revocation): sessions expire, and an operator can revoke them one by one or by issuance period ===")
revoke_body = {"session_ids": [SA["session_id"]]}
expect_ops_auth("[2] POST /ops/sessions/revoke", "POST", "/ops/sessions/revoke", revoke_body)
status, data, raw, _ = ops("POST", "/ops/sessions/revoke", body=revoke_body, token=SA["session_token"])
if status != 401 or data != OPS_AUTH_BODY:
    fail(f"[2] revoke with a member session token: expected 401, got {status} {raw[:200]}")
far_from, far_to = "2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z"
bad_bodies = [
    ("empty object", {}),
    ("empty id list", {"session_ids": []}),
    ("both modes", {"session_ids": [SA["session_id"]], "issued_from": far_from, "issued_to": far_to}),
    ("issued_from only", {"issued_from": far_from}),
    ("issued_to only", {"issued_to": far_to}),
    ("from after to", {"issued_from": far_to, "issued_to": far_from}),
    ("from equals to", {"issued_from": far_from, "issued_to": far_from}),
    ("no time zone", {"issued_from": "2020-01-01T00:00:00", "issued_to": "2020-01-02T00:00:00"}),
    ("id as a string", {"session_ids": [str(SA["session_id"])]}),
    ("id as a boolean", {"session_ids": [True]}),
    ("id zero", {"session_ids": [0]}),
    ("id negative", {"session_ids": [-1]}),
    ("unknown field", {"session_ids": [SA["session_id"]], "all": True}),
    ("member code instead of ids", {"member_code": A["member_code"]}),
]
for label, body in bad_bodies:
    status, data, raw, _ = ops("POST", "/ops/sessions/revoke", body=body)
    if status != 422 or data != INVALID_BODY:
        fail(f"[2] revoke with an invalid body ({label}): expected 422 {INVALID_BODY}, got {status} {raw[:200]}")
# ここまでの要求では何も失効していない
me("[2] session of A after rejected revoke requests", SA, "allowed")
me("[2] session of B after rejected revoke requests", SB, "allowed")

# 個別の失効：A のセッションだけが使えなくなる
status, data, raw, _ = ops("POST", "/ops/sessions/revoke", body=revoke_body)
if status != 200 or data != {"revoked": 1, "session_ids": [SA["session_id"]]}:
    fail(f"[2] revoke one session: expected 200 revoked=1, got {status} {raw[:200]}")
active_ids.discard(SA["session_id"])
me("[2] revoked session of A", SA, "denied_revoked")
me("[2] session of B (not revoked)", SB, "allowed")
me("[2] session of D (not revoked)", SD, "allowed")
status, data, raw, _ = ops("POST", "/ops/sessions/revoke", body={"session_ids": [SA["session_id"], 2147483647]})
if status != 200 or data != {"revoked": 0, "session_ids": []}:
    fail(f"[2] revoking again (and an id that does not exist): expected 200 revoked=0, got {status} {raw[:200]}")

# 失効した会員は、新しい引き継ぎコードで発行し直せる（再度のログインに当たる動き）
SA2 = expect_issue("[2] re-issue for member A with a new transfer code", A, a2)
if not SA2["expires_at"]:
    fail("[2] the issue response lacks expires_at")
me("[2] new session of A", SA2, "allowed")

# 期間での失効：期間の両端を含み、外側のセッションには触れない
win_from = RUN_START
S_old = new_session_fixture(B, "NOW() - INTERVAL '2 hours'")
S_before = new_session_fixture(B, f"TIMESTAMPTZ '{win_from}' - INTERVAL '1 microsecond'")
S_at_from = new_session_fixture(B, f"TIMESTAMPTZ '{win_from}'")
win_to = db_now()
S_at_to = new_session_fixture(C, f"TIMESTAMPTZ '{win_to}'")
S_after = new_session_fixture(C, f"TIMESTAMPTZ '{win_to}' + INTERVAL '1 microsecond'")
for label, s in (("2h before the period", S_old), ("1us before the period", S_before), ("at the start", S_at_from),
                 ("at the end", S_at_to), ("1us after the period", S_after)):
    me(f"[2] fixture session {label}, before the revoke", s, "allowed")
expected_ids = sorted(active_ids | {S_at_from["session_id"], S_at_to["session_id"]})
# 期間の中に、この実行が作っていないセッションがあれば、失効させる前に止まる（同じ DB を別の利用者が使っている）
in_window = psql(f"SELECT coalesce(string_agg(session_id::text, ',' ORDER BY session_id), '') FROM app_sessions "
                 f"WHERE revoked_at IS NULL AND issued_at >= TIMESTAMPTZ '{win_from}' AND issued_at <= TIMESTAMPTZ '{win_to}';")
if in_window != ",".join(str(i) for i in expected_ids):
    print(f"ERROR: the revoke window holds sessions that this run did not create (expected {expected_ids}, found [{in_window}]). "
          "Another client seems to use this lab; nothing was revoked. Run the check on a lab of its own.", file=sys.stderr)
    sys.exit(1)
status, data, raw, _ = ops("POST", "/ops/sessions/revoke", body={"issued_from": win_from, "issued_to": win_to})
if status != 200 or data != {"revoked": len(expected_ids), "session_ids": expected_ids}:
    fail(f"[2] revoke by issuance period: expected revoked ids {expected_ids}, got {status} {raw[:300]}")
active_ids.clear()
for label, s in (("B", SB), ("D", SD), ("A (re-issued)", SA2), ("at the start of the period", S_at_from), ("at the end of the period", S_at_to)):
    me(f"[2] session {label} after the period revoke", s, "denied_revoked")
for label, s in (("2h before the period", S_old), ("1us before the period", S_before), ("1us after the period", S_after)):
    me(f"[2] session {label} (outside the period)", s, "allowed")

# 有効期限：切れたセッションは使えない。切れる前は使える。発行したセッションの期限は30日後
S_expired = new_session_fixture(C, "NOW() - INTERVAL '3 hours'", "NOW() - INTERVAL '1 second'")
S_live = new_session_fixture(C, "NOW() - INTERVAL '3 hours'", "NOW() + INTERVAL '5 minutes'")
me("[2] expired session", S_expired, "denied_expired")
me("[2] session 5 minutes before expiry", S_live, "allowed")

status, data, raw, _ = ops("GET", f"/ops/sessions?member_code={A['member_code']}")
if status != 200 or not isinstance(data, dict) or not isinstance(data.get("sessions"), list):
    fail(f"[2] GET /ops/sessions: expected 200 with sessions, got {status} {raw[:200]}")
rows = data["sessions"]
if [r.get("session_id") for r in rows] != [SA["session_id"], SA2["session_id"]]:
    fail(f"[2] GET /ops/sessions: expected the 2 sessions of A in order, got {rows}")
for r in rows:
    if set(r.keys()) != {"session_id", "member_code", "issued_at", "expires_at", "revoked_at", "revoked_by"}:
        fail(f"[2] GET /ops/sessions: unexpected keys {sorted(r.keys())}")
    if r["member_code"] != A["member_code"] or not r["revoked_at"] or r["revoked_by"] != OPS_NAME:
        fail(f"[2] GET /ops/sessions: expected both sessions of A to be revoked by {OPS_NAME}, got {r}")
    ttl = datetime.fromisoformat(r["expires_at"].replace("Z", "+00:00")) - datetime.fromisoformat(r["issued_at"].replace("Z", "+00:00"))
    if ttl != timedelta(days=30):
        fail(f"[2] expected expires_at to be 30 days after issued_at, got {ttl}")
for tok in (SA["session_token"], SA2["session_token"]):
    if tok in raw or sha256_hex(tok) in raw:
        fail("[2] GET /ops/sessions must not return a token or its hash")
expect_ops_auth("[2] GET /ops/sessions", "GET", f"/ops/sessions?member_code={A['member_code']}")

# トークンは平文で保管されていない
cols = psql("SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'app_sessions';")
if cols != "expires_at,issued_at,member_id,revoked_at,revoked_by,session_id,token_sha256":
    fail(f"[2] unexpected app_sessions columns: {cols}")
for s in (SA, SB, SD, SA2):
    hit = psql(f"SELECT count(*) FROM app_sessions s WHERE s::text LIKE '%{s['session_token']}%';")
    stored = psql(f"SELECT count(*) FROM app_sessions WHERE session_id = {s['session_id']} AND token_sha256 = '{sha256_hex(s['session_token'])}';")
    if hit != "0" or stored != "1":
        fail(f"[2] expected session {s['session_id']} to be stored as SHA-256 only (plaintext rows={hit}, hash rows={stored})")
print(f"PASS [2]: revoke needs an operator; {len(bad_bodies)} invalid bodies changed nothing; one session was revoked alone; "
      f"the period revoke hit exactly {len(expected_ids)} sessions (both edges included, 3 outside untouched); "
      "a revoked member was re-issued with a new code; expiry is enforced; tokens are stored as SHA-256 only.")

# =============================================================================
print("=== [3] Layer 3 (records): every profile read is recorded with the session that made it ===")
status, data, raw, _ = ops("GET", f"/ops/access-logs?after_log_id={start_access_id}")
if status != 200 or not isinstance(data, dict) or not isinstance(data.get("logs"), list):
    fail(f"[3] GET /ops/access-logs: expected 200 with logs, got {status} {raw[:200]}")
for r in data["logs"]:
    if set(r.keys()) != {"log_id", "occurred_at", "member_code", "action", "session_id", "decision"}:
        fail(f"[3] unexpected access record keys {sorted(r.keys())}")
actual = [(r["member_code"], r["session_id"], r["action"], r["decision"]) for r in data["logs"]]
if actual != expected_access:
    fail(f"[3] access records do not match the requests of this run 1-to-1\nexpected ({len(expected_access)}): {expected_access}\nactual   ({len(actual)}): {actual}")
ids = [r["log_id"] for r in data["logs"]]
if ids != sorted(ids) or len(set(ids)) != len(ids):
    fail("[3] access record ids are not strictly increasing")

# 同じ会員 A の2つのセッションの取得を、記録で見分けられる
status, data, raw_a, _ = ops("GET", f"/ops/access-logs?member_code={A['member_code']}&after_log_id={start_access_id}")
if status != 200 or not isinstance(data, dict):
    fail(f"[3] GET /ops/access-logs?member_code=: expected 200, got {status} {raw_a[:200]}")
actual_a = [(r["member_code"], r["session_id"], r["action"], r["decision"]) for r in data["logs"]]
if actual_a != [e for e in expected_access if e[0] == A["member_code"]]:
    fail(f"[3] filtered access records of A do not match: {actual_a}")
allowed_sessions_of_a = {e[1] for e in actual_a if e[3] == "allowed"}
if allowed_sessions_of_a != {SA["session_id"], SA2["session_id"]}:
    fail(f"[3] expected allowed reads of A by 2 distinct sessions, got {allowed_sessions_of_a}")
if (A["member_code"], SA["session_id"], "profile_read", "denied_revoked") not in actual_a:
    fail("[3] the use of the revoked session of A is not recorded")
expect_ops_auth("[3] GET /ops/access-logs", "GET", "/ops/access-logs")

# 記録にトークン・引き継ぎコード（とそのハッシュ）が入っていない
dump = psql(f"SELECT coalesce(json_agg(t)::text, '[]') FROM profile_access_logs t WHERE log_id > {start_access_id};")
if dump.count('"log_id"') != len(expected_access):
    fail("[3] could not read the access records for the secret scan")
for value in sorted(secrets_used):
    if value in dump or sha256_hex(value) in dump or value in raw or value in raw_a:
        fail("[3] a session token or transfer code (or its hash) was found in the records")
print(f"PASS [3]: {len(actual)} profile reads of this run match the access records 1-to-1 (member, session, decision); "
      f"the 2 sessions of member A are told apart; no token or transfer code among {len(secrets_used)} values is in the records.")

# =============================================================================
print("=== [4] Layer 4 (detection): every issuance attempt is recorded, and a burst raises an alert ===")
status, data, raw, _ = ops("GET", f"/ops/issue-logs?after_log_id={start_issue_id}")
if status != 200 or not isinstance(data, dict) or not isinstance(data.get("logs"), list):
    fail(f"[4] GET /ops/issue-logs: expected 200 with logs, got {status} {raw[:200]}")
issue_rows = data["logs"]
for r in issue_rows:
    if set(r.keys()) != {"log_id", "occurred_at", "attempted_member_code", "outcome", "reason", "session_id"}:
        fail(f"[4] unexpected issue record keys {sorted(r.keys())}")
actual_issue = [(r["attempted_member_code"], r["outcome"], r["reason"], r["session_id"]) for r in issue_rows]
pos = 0
for item in expected_issue:
    if isinstance(item, dict):   # 同時に送った要求は順序を問わない
        n = len(item["group"])
        if sorted(actual_issue[pos:pos + n], key=repr) != sorted(item["group"], key=repr):
            fail(f"[4] issue records of the concurrent requests do not match: {actual_issue[pos:pos + n]}")
        pos += n
    else:
        if pos >= len(actual_issue) or actual_issue[pos] != item:
            fail(f"[4] issue record #{pos + 1} does not match: expected {item}, got {actual_issue[pos] if pos < len(actual_issue) else None}")
        pos += 1
if pos != len(actual_issue):
    fail(f"[4] {len(actual_issue) - pos} unexpected extra issue records: {actual_issue[pos:]}")
recorded_n = pos

# 発行の試行の記録にも、トークン・引き継ぎコード（とそのハッシュ）が入っていない
issue_dump = psql(f"SELECT coalesce(json_agg(t)::text, '[]') FROM credential_issue_logs t WHERE log_id > {start_issue_id};")
if issue_dump.count('"log_id"') != recorded_n:
    fail("[4] could not read the issue records for the secret scan")
for value in sorted(secrets_used):
    if value in issue_dump or sha256_hex(value) in issue_dump or value in raw:
        fail("[4] a session token or transfer code (or its hash) was found in the issue records")

# 急増の検知：この時点より後の試行だけを数える（after_log_id）。9件では警告なし、10件めで警告
base_id = issue_rows[-1]["log_id"]

def alerts_after(log_id):
    status, data, raw, _ = ops("GET", f"/ops/alerts?after_log_id={log_id}")
    if status != 200 or not isinstance(data, dict) or data.get("window_minutes") != 10 or data.get("threshold") != 10 \
            or not isinstance(data.get("alerts"), list):
        fail(f"[4] GET /ops/alerts: expected 200 with window_minutes=10, threshold=10 and alerts, got {status} {raw[:200]}")
    return data["alerts"]

if alerts_after(base_id) != []:
    fail("[4] expected no alert before the burst")
walk_base = 7_000_000 + secrets.randbelow(900_000)
for i in range(9):
    expect_reject(f"walk #{i + 1}", {"legacy_member_code": f"LM-{walk_base + i}"}, "missing_proof", f"LM-{walk_base + i}")
if alerts_after(base_id) != []:
    fail("[4] expected no alert at 9 attempts (threshold is 10)")
expect_reject("walk #10", {"legacy_member_code": f"LM-{walk_base + 9}"}, "missing_proof", f"LM-{walk_base + 9}")
want = {"kind": "migration_attempt_burst", "attempt_count": 10, "issued_count": 0, "rejected_count": 10,
        "distinct_member_codes": 10, "first_log_id": base_id + 1, "last_log_id": base_id + 10}
got = alerts_after(base_id)
if got != [want]:
    fail(f"[4] expected exactly one alert {want} at 10 attempts, got {got}")
if not alerts_after(0):
    fail("[4] expected GET /ops/alerts without a starting point to raise the alert as well")

# 発行できた試行も数える（認証層が破られたときにも気づけるように）
E = new_member("e")
SE = expect_issue("[4] valid issuance during the burst", E, new_code(E, "e1"))
want.update({"attempt_count": 11, "issued_count": 1, "distinct_member_codes": 11, "last_log_id": base_id + 11})
got = alerts_after(base_id)
if got != [want]:
    fail(f"[4] expected the issued attempt to be counted: {want}, got {got}")

# 時間の境界：9分前の試行は数え、11分前の試行は数えない（検査のために、DB の管理者で記録の時刻をずらす）。
# ずらすのはこの実行の11件だけ。ほかの記録が増えていれば、ずらす前に止まる（同じ DB を別の利用者が使っている）
burst_ids = list(range(base_id + 1, base_id + 12))
found_ids = psql(f"SELECT coalesce(string_agg(log_id::text, ',' ORDER BY log_id), '') FROM credential_issue_logs WHERE log_id > {base_id};")
if found_ids != ",".join(str(i) for i in burst_ids):
    print(f"ERROR: issue records other than the 11 attempts of this run were added (found [{found_ids}]). "
          "Another client seems to use this lab; no record time was changed. Run the check on a lab of its own.", file=sys.stderr)
    sys.exit(1)

def backdate(minutes):
    moved = psql(f"WITH u AS (UPDATE credential_issue_logs SET occurred_at = occurred_at - INTERVAL '{minutes} minutes' "
                 f"WHERE log_id BETWEEN {burst_ids[0]} AND {burst_ids[-1]} RETURNING 1) SELECT count(*) FROM u;")
    if moved != str(len(burst_ids)):
        fail(f"[4] expected to move the time of {len(burst_ids)} records, moved {moved}")

backdate(9)
if alerts_after(base_id) != [want]:
    fail("[4] attempts 9 minutes old must still be counted (window is 10 minutes)")
backdate(2)
if alerts_after(base_id) != []:
    fail("[4] attempts 11 minutes old must not be counted (window is 10 minutes)")
expect_ops_auth("[4] GET /ops/alerts", "GET", "/ops/alerts")
expect_ops_auth("[4] GET /ops/issue-logs", "GET", "/ops/issue-logs")
print(f"PASS [4]: {recorded_n} issuance attempts of this run match the issue records 1-to-1 (member code, outcome, reason, session); "
      "no alert at 9 attempts, one alert at 10, issued attempts are counted, and attempts older than 10 minutes drop out.")

# =============================================================================
print("=== [5] Shared hardening: entrances, host ports, non-root, internal network, least privilege ===")
# 利用者の入口からは /ops/ 以下に届かない（運用者トークンと入口のヘッダーを付けても 404）
spoof = {"X-Lab-Entrance": "ops"}
for method, path in (("GET", "/ops/alerts"), ("GET", "/ops/access-logs"), ("GET", "/ops/issue-logs"),
                     ("GET", f"/ops/sessions?member_code={A['member_code']}"), ("GET", "/ops"), ("GET", "//ops/alerts"),
                     ("GET", "/api/../ops/alerts"), ("GET", "/%6Fps/alerts"), ("GET", "/OPS/alerts"), ("GET", "/ops/../ops/alerts")):
    status, _, raw, _ = http(method, f"{BASE}{path}", token=OPS_TOKEN, headers=spoof)
    if status != 404:
        fail(f"[5] {method} {path} on the public entrance: expected 404, got {status} {raw[:120]}")
    if "alerts" in raw or "logs" in raw or "sessions" in raw:
        fail(f"[5] {method} {path} on the public entrance returned operator data")
status, data, raw, _ = http("POST", f"{BASE}/ops/sessions/revoke", body={"session_ids": [SE["session_id"]]}, token=OPS_TOKEN, headers=spoof)
if status != 404:
    fail(f"[5] POST /ops/sessions/revoke on the public entrance: expected 404, got {status}")
me("[5] session of E after the revoke attempt on the public entrance", SE, "allowed")
# 運用者の入口は /api/ 以下を通さない。/ops/ は通す（対照）
status, _, raw, _ = http("GET", f"{OPS}/api/me", token=SE["session_token"])
if status != 404:
    fail(f"[5] GET /api/me on the operator entrance: expected 404, got {status}")
status, data, raw, _ = ops("GET", "/ops/alerts")
if status != 200:
    fail(f"[5] control: GET /ops/alerts on the operator entrance: expected 200, got {status}")

# ホストに出しているのは gateway の2つのポート（127.0.0.1）だけ
def inspect(fmt, cid):
    return run(["docker", "inspect", "-f", fmt, cid])

project = os.environ["COMPOSE_PROJECT_NAME"]
cids = {svc: run(["docker", "container", "ls", "-q",
                  "--filter", f"label=com.docker.compose.project={project}",
                  "--filter", f"label=com.docker.compose.service={svc}"]) for svc in ("db", "api", "gateway")}
for svc, cid in cids.items():
    if not cid or "\n" in cid:
        fail(f"[5] expected exactly one running container for {svc}, got {cid!r}")
for svc in ("db", "api"):
    ports = json.loads(inspect("{{json .NetworkSettings.Ports}}", cids[svc]))
    if any(v for v in ports.values()):
        fail(f"[5] {svc} has published host ports: {ports}")
gw_ports = json.loads(inspect("{{json .NetworkSettings.Ports}}", cids["gateway"]))
published = {k: v for k, v in gw_ports.items() if v}
want_ports = {"8080/tcp": os.environ["LAB_PORT"], "8081/tcp": os.environ["LAB_OPS_PORT"]}
if set(published.keys()) != set(want_ports.keys()):
    fail(f"[5] gateway publishes unexpected ports: {published}")
for key, host_port in want_ports.items():
    b = published[key]
    if len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != host_port:
        fail(f"[5] gateway {key} is not bound to 127.0.0.1:{host_port} only: {b}")

# api は root で動いていない
uid = run(["docker", "compose", "exec", "-T", "api", "python3", "-c",
           "print([l.split()[1] for l in open('/proc/1/status') if l.startswith('Uid:')][0])"])
if not uid.isdigit() or uid == "0":
    fail(f"[5] api PID 1 runs as uid={uid!r}, expected a non-root uid")
# 実行するユーザーは、自分のコード（/app/main.py）と /app を書き換えられない（root の所有・読み取りだけ）
code_access = run(["docker", "compose", "exec", "-T", "api", "python3", "-c",
                   "import os; print(os.stat('/app/main.py').st_uid, os.access('/app/main.py', os.W_OK), os.access('/app', os.W_OK))"])
if code_access != "0 False False":
    fail(f"[5] api code must be root-owned and read-only for the running user (uid owner, writable file, writable dir = {code_access!r})")

# db は内部ネットワーク（internal: true）だけにつながっている
db_nets = list(json.loads(inspect("{{json .NetworkSettings.Networks}}", cids["db"])).keys())
if len(db_nets) != 1:
    fail(f"[5] db is attached to {db_nets}, expected exactly one network")
if run(["docker", "network", "inspect", "-f", "{{.Internal}}", db_nets[0]]) != "true":
    fail(f"[5] the network of db ({db_nets[0]}) is not internal")
gw_nets = list(json.loads(inspect("{{json .NetworkSettings.Networks}}", cids["gateway"])).keys())
if db_nets[0] in gw_nets:
    fail("[5] gateway is attached to the network of db")

# アプリの接続ロールの権限（api コンテナの中から、アプリと同じ接続で確かめる）
probe = r'''
import json, os, sys, psycopg
sa_id, a1_hash = int(sys.argv[1]), sys.argv[2]
denied = [
    ("delete access records", "DELETE FROM profile_access_logs"),
    ("update access records", "UPDATE profile_access_logs SET decision = 'allowed'"),
    ("truncate access records", "TRUNCATE profile_access_logs"),
    ("backdate an access record", "INSERT INTO profile_access_logs (occurred_at, member_id, session_id, action, decision) SELECT now() - interval '1 day', member_id, session_id, 'profile_read', 'allowed' FROM app_sessions LIMIT 1"),
    ("delete issue records", "DELETE FROM credential_issue_logs"),
    ("update issue records", "UPDATE credential_issue_logs SET outcome = 'issued'"),
    ("truncate issue records", "TRUNCATE credential_issue_logs"),
    ("backdate an issue record", "INSERT INTO credential_issue_logs (occurred_at, outcome, reason) VALUES (now() - interval '1 day', 'rejected', 'bad_proof')"),
    ("delete sessions", "DELETE FROM app_sessions"),
    ("extend a session", "UPDATE app_sessions SET expires_at = now() + interval '10 years'"),
    ("rewrite a session token hash", "UPDATE app_sessions SET token_sha256 = 'x'"),
    ("move a session to another member", "UPDATE app_sessions SET member_id = 1"),
    ("backdate a session", "INSERT INTO app_sessions (member_id, token_sha256, issued_at, expires_at) VALUES (1, 'x', now() - interval '1 day', now() + interval '1 day')"),
    ("update members", "UPDATE lab_members SET email = 'x@example.invalid'"),
    ("delete members", "DELETE FROM lab_members"),
    ("create a transfer code", "INSERT INTO legacy_transfer_codes (member_id, code_sha256, expires_at) VALUES (1, 'x', now() + interval '1 day')"),
    ("extend a transfer code", "UPDATE legacy_transfer_codes SET expires_at = now() + interval '1 year'"),
    ("delete transfer codes", "DELETE FROM legacy_transfer_codes"),
    ("rewrite an operator token", "UPDATE lab_operators SET token_sha256 = 'x'"),
    ("create an operator", "INSERT INTO lab_operators (operator_id, operator_name, token_sha256) VALUES (99, 'x', 'x')"),
]
restricted = [
    ("un-revoke a session", f"UPDATE app_sessions SET revoked_at = NULL, revoked_by = NULL WHERE session_id = {sa_id}"),
    ("re-arm a consumed transfer code", f"UPDATE legacy_transfer_codes SET consumed_at = NULL WHERE code_sha256 = '{a1_hash}'"),
]
out = {"is_super": None, "can_read": None, "results": []}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["is_super"] = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]
    out["can_read"] = conn.execute("SELECT count(*) FROM lab_members").fetchone()[0] > 0
    out["revoked_rows"] = conn.execute(f"SELECT count(*) FROM app_sessions WHERE session_id = {sa_id} AND revoked_at IS NOT NULL").fetchone()[0]
    out["consumed_rows"] = conn.execute(f"SELECT count(*) FROM legacy_transfer_codes WHERE code_sha256 = '{a1_hash}' AND consumed_at IS NOT NULL").fetchone()[0]
    for want, items in (("42501", denied), ("23001", restricted)):
        for label, sql in items:
            state = "succeeded"
            try:
                conn.execute("BEGIN")
                conn.execute(sql)
            except psycopg.Error as exc:
                state = exc.sqlstate
            finally:
                conn.execute("ROLLBACK")
            out["results"].append([label, want, state])
print(json.dumps(out))
'''
p_out = run(["docker", "compose", "exec", "-T", "api", "python3", "-c", probe, str(SA["session_id"]), sha256_hex(a1)])
try:
    res = json.loads(p_out.splitlines()[-1])
except (ValueError, IndexError):
    fail(f"[5] could not read the privilege probe output: {p_out[-300:]}")
if res.get("is_super") is not False or res.get("can_read") is not True:
    fail(f"[5] expected a non-superuser app role that can read lab_members, got {res.get('is_super')} / {res.get('can_read')}")
if res.get("revoked_rows") != 1 or res.get("consumed_rows") != 1:
    fail(f"[5] the probe targets (a revoked session, a consumed code) were not found: {res.get('revoked_rows')} / {res.get('consumed_rows')}")
if len(res.get("results", [])) != 22:
    fail(f"[5] expected 22 privilege probes, got {len(res.get('results', []))}")
for label, want_state, state in res["results"]:
    if state != want_state:
        fail(f"[5] privilege probe '{label}': expected SQLSTATE {want_state}, got {state}")
# 対照：検査のあとも、失効と使用済みはそのまま
me("[5] revoked session of A after the probes", SA, "denied_revoked")
expect_reject("consumed code of A after the probes", {"legacy_member_code": A["member_code"], "transfer_code": a1}, "consumed_proof", A["member_code"])
print("PASS [5]: /ops/ is unreachable from the public entrance (11 forms); only gateway publishes ports, on 127.0.0.1; "
      "api runs as non-root and cannot write its own code; db sits on an internal network only; 20 operations are denied with 42501 and 2 with 23001; "
      f"all {len(ops_no_store)} operator responses carried Cache-Control: no-store.")

print("ALL FIXED VERIFICATION CHECKS PASSED")
PY
