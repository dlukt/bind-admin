-- name: InsertJournalEvent :exec
INSERT INTO journal_events (actor_id, occurred_at_us, target_kind, target_id, action, result)
VALUES (?, ?, ?, ?, ?, ?);

-- name: ListJournalEvents :many
SELECT id, actor_id, occurred_at_us, target_kind, target_id, action, result
FROM journal_events AS event
WHERE occurred_at_us >= sqlc.arg(from_us) AND occurred_at_us <= sqlc.arg(through_us)
  AND (occurred_at_us, id) < (CAST(sqlc.arg(before_us) AS INTEGER), CAST(sqlc.arg(before_id) AS INTEGER))
  AND (CAST(sqlc.arg(filter_action) AS TEXT) = '' OR action = sqlc.arg(filter_action))
  AND (CAST(sqlc.arg(filter_result) AS TEXT) = '' OR result = sqlc.arg(filter_result))
  AND (CAST(sqlc.arg(all_targets) AS INTEGER) OR EXISTS (
      SELECT 1 FROM json_each(CAST(sqlc.arg(readable_targets) AS TEXT)) AS allowed
      WHERE json_extract(allowed.value, '$.kind') = event.target_kind
        AND COALESCE(json_extract(allowed.value, '$.id'), '') = event.target_id
  ))
ORDER BY occurred_at_us DESC, id DESC
LIMIT sqlc.arg(batch_size);
