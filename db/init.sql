-- 架空の会員アプリ（教材用）。データはすべて架空の見本で、実在の人物・店舗とは無関係。
-- 脆弱性のある構成：アプリの接続ロール lab_app に全テーブルの全操作を許している。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

-- 旧アプリから引き継ぐ会員の情報（氏名・住所・電話番号・パスワード・カード情報は持たない設定）
CREATE TABLE lab_members (
    member_id INTEGER PRIMARY KEY,
    member_code TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    birth_date DATE NOT NULL,
    gender TEXT NOT NULL,
    prefecture TEXT NOT NULL,
    favorite_store TEXT NOT NULL,
    child_birthday DATE
);

INSERT INTO lab_members (member_id, member_code, email, birth_date, gender, prefecture, favorite_store, child_birthday) VALUES
    (1, 'LM-1001', 'member1001@example.invalid', '1988-04-12', 'female', '東京都', 'サンプル中央店', '2019-06-03'),
    (2, 'LM-1002', 'member1002@example.invalid', '1992-11-30', 'male', '神奈川県', 'サンプル北店', NULL),
    (3, 'LM-1003', 'member1003@example.invalid', '1979-01-25', 'female', '埼玉県', 'サンプル東店', '2021-02-14'),
    (4, 'LM-1004', 'member1004@example.invalid', '2001-07-08', 'unspecified', '千葉県', 'サンプル南店', NULL),
    (5, 'LM-1005', 'member1005@example.invalid', '1995-09-17', 'male', '東京都', 'サンプル西店', NULL),
    (6, 'LM-1006', 'member1006@example.invalid', '1983-12-02', 'female', '大阪府', 'サンプル港店', '2018-10-21');

-- 引き継ぎコード：旧アプリにログインした本人だけが旧アプリの画面で受け取る、という設定の秘密。
-- DB には SHA-256 だけを置く。下の平文は教材用の固定値。
CREATE TABLE legacy_transfer_codes (
    code_id SERIAL PRIMARY KEY,
    member_id INTEGER NOT NULL REFERENCES lab_members(member_id),
    code_sha256 TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

INSERT INTO legacy_transfer_codes (member_id, code_sha256, expires_at) VALUES
    (1, encode(sha256('xfer-demo-1001-a'::bytea), 'hex'), NOW() + INTERVAL '30 days'),
    (1, encode(sha256('xfer-demo-1001-b'::bytea), 'hex'), NOW() + INTERVAL '30 days'),
    (2, encode(sha256('xfer-demo-1002-a'::bytea), 'hex'), NOW() + INTERVAL '30 days'),
    (3, encode(sha256('xfer-demo-1003-a'::bytea), 'hex'), NOW() + INTERVAL '30 days'),
    (4, encode(sha256('xfer-demo-1004-a'::bytea), 'hex'), NOW() + INTERVAL '30 days'),
    -- LM-1005 のコードは期限切れ。LM-1006 にはコードを発行していない。
    (5, encode(sha256('xfer-demo-1005-old'::bytea), 'hex'), TIMESTAMPTZ '2026-01-01T00:00:00+09:00');

-- 新アプリのセッション（この教材での「認証情報」）
CREATE TABLE app_sessions (
    session_id SERIAL PRIMARY KEY,
    member_id INTEGER NOT NULL REFERENCES lab_members(member_id),
    session_token TEXT NOT NULL UNIQUE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 会員情報を取得した記録
CREATE TABLE profile_access_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    member_id INTEGER NOT NULL REFERENCES lab_members(member_id),
    action TEXT NOT NULL
);

-- 運用者（教材用の固定トークン ops-demo-token-01 の SHA-256 だけを置く）
CREATE TABLE lab_operators (
    operator_id INTEGER PRIMARY KEY,
    operator_name TEXT NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE
);

INSERT INTO lab_operators (operator_id, operator_name, token_sha256) VALUES
    (1, 'lab-operator-01', encode(sha256('ops-demo-token-01'::bytea), 'hex'));

GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO lab_app;
