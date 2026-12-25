-- 룰의 판본, 로그 묶음, 그리고 "어느 판본을 어느 묶음에 돌렸더니 무엇이 걸렸는가".
-- 판본과 묶음은 내용의 해시로 구분한다. 같은 내용은 한 번만 기록된다.

CREATE TABLE rule_version (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sha256        text        NOT NULL UNIQUE,
    sigma_id      text,
    title         text,
    level         text,
    body          text        NOT NULL,
    origin        text        NOT NULL CHECK (origin IN ('sigmahq', 'user', 'agent', 'test')),
    parent_sha256 text,       -- 이 판본이 어느 판본을 고친 것인지
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE logset (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sha256             text        NOT NULL UNIQUE,
    name               text        NOT NULL,
    -- synthetic: 실제 로그를 코드로 변형해 만든 것. 실제 로그와 섞이지 않게 구분한다.
    kind               text        NOT NULL CHECK (kind IN ('attack', 'benign', 'synthetic', 'upload')),
    events             integer     NOT NULL,
    unreadable         integer     NOT NULL,
    normalizer_version text        NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE rule_run (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_version_id bigint      NOT NULL REFERENCES rule_version (id),
    logset_id       bigint      NOT NULL REFERENCES logset (id),
    engine_version  text        NOT NULL,
    status          text        NOT NULL
        CHECK (status IN ('ok', 'invalid_rule', 'unsupported', 'unverifiable', 'error')),
    reason          text        NOT NULL,
    scope_events    integer     NOT NULL,
    match_count     integer     NOT NULL,
    fields          jsonb       NOT NULL,
    missing_fields  jsonb       NOT NULL,
    scopes          jsonb       NOT NULL,
    duration_ms     integer     NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    -- 같은 판본을 같은 묶음에 같은 실행기로 돌린 기록은 하나뿐이다.
    UNIQUE (rule_version_id, logset_id, engine_version)
);

CREATE TABLE rule_run_match (
    run_id      bigint  NOT NULL REFERENCES rule_run (id) ON DELETE CASCADE,
    event_row   integer NOT NULL,
    file_sha256 text    NOT NULL,
    file_name   text    NOT NULL,
    record_id   bigint,
    scope       text    NOT NULL,
    PRIMARY KEY (run_id, event_row)
);
