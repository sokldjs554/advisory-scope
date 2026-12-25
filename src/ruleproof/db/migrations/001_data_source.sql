-- 받아 온 외부 자료의 출처 기록.
-- 평가에 쓴 자료가 어디서, 어느 버전으로, 언제 왔는지를 남긴다.
CREATE TABLE data_source (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        text        NOT NULL,
    kind        text        NOT NULL CHECK (kind IN ('git', 'file')),
    url         text        NOT NULL,
    version     text        NOT NULL,          -- git 커밋 또는 릴리스 태그
    sha256      text,                          -- file일 때 내용 해시
    license     text        NOT NULL,
    fetched_at  timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (name, version, sha256)
);
