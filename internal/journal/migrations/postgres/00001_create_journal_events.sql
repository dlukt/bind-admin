-- +goose Up
CREATE TABLE journal_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id TEXT NOT NULL,
    occurred_at_us BIGINT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    action TEXT NOT NULL,
    result TEXT NOT NULL
);

CREATE INDEX journal_events_time_idx ON journal_events (occurred_at_us, id);

-- +goose Down
DROP TABLE journal_events;
