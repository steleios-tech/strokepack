-- Unicode stroke script: 13 strokes per code point (3^13 > 0x10FFFF), and
-- shared planes for special characters, emoji and mathematical symbols.
-- Embeddings are derived data: rerun `bun run seed` and `bun run seed:words`.

-- Emoji and other non-ASCII text need a UTF-8 database: fail closed otherwise.
DO $$
BEGIN
    IF current_setting('server_encoding') <> 'UTF8' THEN
        RAISE EXCEPTION 'langdb must use UTF8 encoding, found %', current_setting('server_encoding');
    END IF;
END $$;

TRUNCATE char_embedding, word;
DROP INDEX char_embedding_cosine_idx;
DROP INDEX word_embedding_cosine_idx;

-- "language" now holds every plane: one per language plus the shared ones.
ALTER TABLE language
    DROP CONSTRAINT language_code_check,
    ALTER COLUMN code TYPE varchar(16),
    ADD COLUMN kind varchar(16) NOT NULL DEFAULT 'language'
        CHECK (kind IN ('language', 'special', 'emoji', 'math')),
    ADD CONSTRAINT language_code_check CHECK (
        (kind = 'language' AND code ~ '^[a-z]{2,3}$')
        OR (kind <> 'language' AND code = kind));

ALTER TABLE char_embedding
    DROP CONSTRAINT char_embedding_code_point_check,
    DROP CONSTRAINT char_embedding_ternary_check,
    DROP CONSTRAINT char_embedding_strokes_check,
    ALTER COLUMN code_point TYPE integer,
    ALTER COLUMN ternary TYPE char(13),
    ALTER COLUMN strokes TYPE char(13),
    DROP COLUMN embedding,
    ADD COLUMN embedding vector(39) NOT NULL,
    ADD CONSTRAINT char_embedding_code_point_check CHECK (
        code_point BETWEEN 0 AND 1114111 AND code_point NOT BETWEEN 55296 AND 57343),
    ADD CONSTRAINT char_embedding_ternary_check CHECK (ternary ~ '^[012]{13}$'),
    ADD CONSTRAINT char_embedding_strokes_check CHECK (strokes ~ '^[\|/]{13}$');

-- Words: 1-24 code points, no whitespace or controls; 24 x 39 = 936 dims.
ALTER TABLE word
    DROP CONSTRAINT word_text_check,
    DROP COLUMN embedding,
    ADD COLUMN embedding vector(936) NOT NULL,
    ADD CONSTRAINT word_text_check CHECK (
        char_length(text) BETWEEN 1 AND 24 AND text !~ '[[:space:][:cntrl:]]');

CREATE INDEX char_embedding_cosine_idx
    ON char_embedding USING hnsw (embedding vector_cosine_ops);
CREATE INDEX word_embedding_cosine_idx
    ON word USING hnsw (embedding vector_cosine_ops);
