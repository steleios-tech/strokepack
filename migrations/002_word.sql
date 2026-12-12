-- Word embeddings: each character of the word fills its own 15D slot
-- (24 slots = 360 dims, unused slots are 0), scaled to unit length.
CREATE TABLE word (
    id          bigserial PRIMARY KEY,
    language_id integer     NOT NULL REFERENCES language (id) ON DELETE CASCADE,
    text        varchar(24) NOT NULL CHECK (text ~ '^[!-~]{1,24}$'),
    embedding   vector(360) NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (language_id, text)
);

CREATE INDEX word_embedding_cosine_idx
    ON word USING hnsw (embedding vector_cosine_ops);
