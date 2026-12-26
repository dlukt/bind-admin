-- name: InsertJournalEvent :exec
INSERT INTO journal_events (actor_id, occurred_at_us, target_kind, target_id, action, result)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: ListJournalEvents :many
SELECT id, actor_id, occurred_at_us, target_kind, target_id, action, result
FROM journal_events AS event
WHERE occurred_at_us >= sqlc.arg(from_us) AND occurred_at_us <= sqlc.arg(through_us)
  AND (occurred_at_us, id) < (sqlc.arg(before_us)::bigint, sqlc.arg(before_id)::bigint)
  AND (sqlc.arg(filter_action)::text = '' OR action = sqlc.arg(filter_action))
  AND (sqlc.arg(filter_result)::text = '' OR result = sqlc.arg(filter_result))
  AND (sqlc.arg(all_targets)::boolean OR EXISTS (
      SELECT 1 FROM jsonb_to_recordset(sqlc.arg(readable_targets)::jsonb) AS allowed(kind text, id text)
      WHERE allowed.kind = event.target_kind AND COALESCE(allowed.id, '') = event.target_id
  ))
ORDER BY occurred_at_us DESC, id DESC
LIMIT sqlc.arg(batch_size);
