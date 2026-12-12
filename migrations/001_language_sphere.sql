-- Language sphere: one plane per language through the sphere's centre,
-- one embedding per printable ASCII character on each language's plane.
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE language (
    id          serial PRIMARY KEY,
    code        varchar(3)  NOT NULL UNIQUE CHECK (code ~ '^[a-z]{2,3}$'),
    name        varchar(64) NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 64),
    -- Rotation of the plane around the shared vertical axis, in [0, pi).
    plane_angle double precision NOT NULL CHECK (plane_angle >= 0 AND plane_angle < pi()),
    -- Unit normal of the plane (3D).
    normal      vector(3)   NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE char_embedding (
    id          bigserial PRIMARY KEY,
    language_id integer  NOT NULL REFERENCES language (id) ON DELETE CASCADE,
    code_point  smallint NOT NULL CHECK (code_point BETWEEN 32 AND 126),
    ch          char(1)  NOT NULL,
    -- Code point in base 3, 5 digits (e.g. 'A' = 65 = '02102').
    ternary     char(5)  NOT NULL CHECK (ternary ~ '^[012]{5}$'),
    -- Same digits drawn as strokes: 0 = '\', 1 = '|', 2 = '/'.
    strokes     char(5)  NOT NULL CHECK (strokes ~ '^[\\|/]{5}$'),
    -- 5 strokes x 3D slope direction on the language plane, unit length.
    embedding   vector(15) NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (language_id, code_point)
);

CREATE INDEX char_embedding_cosine_idx
    ON char_embedding USING hnsw (embedding vector_cosine_ops);
