package store

import (
	"context"

	"github.com/nasi-lemak/armada/internal/api"
)

// Notes are kept per alert, not per incident: incidents are worked out from
// the alerts each time, and a note must stay with them when the grouping
// changes. One note on an incident is one row per alert, with the same ID.

// AddAlertNote records a note on several alerts.
func (s *Store) AddAlertNote(ctx context.Context, n *api.IncidentNote, alertIDs []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range alertIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_notes (id, alert_id, at, author, text, shared) VALUES (?,?,?,?,?,?)`,
			n.ID, id, ts(n.At), n.Author, n.Text, n.Shared); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AlertNotes returns the notes on any of the alerts, oldest first.
func (s *Store) AlertNotes(ctx context.Context, alertIDs []string) ([]api.IncidentNote, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT id, at, author, text, shared FROM alert_notes
		WHERE alert_id IN (SELECT value FROM json_each(?)) ORDER BY at, id`, mustJSON(alertIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.IncidentNote{}
	for rows.Next() {
		var n api.IncidentNote
		var at int64
		if err := rows.Scan(&n.ID, &at, &n.Author, &n.Text, &n.Shared); err != nil {
			return nil, err
		}
		n.At = fromTS(at)
		out = append(out, n)
	}
	return out, rows.Err()
}
