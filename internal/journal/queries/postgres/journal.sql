-- name: InsertJournalEvent :exec
INSERT INTO journal_events (actor_id, occurred_at_us, target_kind, target_id, action, result)
VALUES ($1, $2, $3, $4, $5, $6);
