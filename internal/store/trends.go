package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// TrendSeries is one series' recent history, in buckets of hourly
// summaries, for forecasting.
type TrendSeries struct {
	DeviceID, Name, Kind, Unit string
	Points                     []TrendPoint
}

// TrendPoint is one bucket: when it starts, and the lowest, average and
// highest value in it.
type TrendPoint struct {
	At            time.Time
	Min, Avg, Max float64
}

// TrendHistory calls fn for each series of one of kinds (on deviceID, or
// every device when it is "") with its hourly summaries since from, grouped
// into buckets. Series are read one at a time, so the whole fleet's history
// is never in memory at once.
func (s *Store) TrendHistory(ctx context.Context, kinds []string, deviceID string, from time.Time, bucket time.Duration, fn func(*TrendSeries) error) error {
	if len(kinds) == 0 {
		return nil
	}
	b := int64(bucket / time.Second)
	if b < 3600 {
		b = 3600
	}
	args := []any{b, b}
	for _, k := range kinds {
		args = append(args, k)
	}
	q := `SELECT s.id, s.device_id, s.name, s.kind, s.unit, (h.hour/?)*? AS b, MIN(h.vmin), AVG(h.vavg), MAX(h.vmax)
		FROM series s JOIN samples_hourly h ON h.series_id = s.id
		WHERE s.kind IN (?` + strings.Repeat(",?", len(kinds)-1) + `) AND h.hour >= ? AND h.vavg IS NOT NULL`
	args = append(args, from.Unix())
	if deviceID != "" {
		q += ` AND s.device_id = ?`
		args = append(args, deviceID)
	}
	q += ` GROUP BY s.id, b ORDER BY s.id, b`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var cur *TrendSeries
	var curID int64 = -1
	for rows.Next() {
		var id, at int64
		var dev, name, kind, unit string
		var lo, avg, hi sql.NullFloat64
		if err := rows.Scan(&id, &dev, &name, &kind, &unit, &at, &lo, &avg, &hi); err != nil {
			return err
		}
		if id != curID {
			if cur != nil {
				if err := fn(cur); err != nil {
					return err
				}
			}
			cur, curID = &TrendSeries{DeviceID: dev, Name: name, Kind: kind, Unit: unit}, id
		}
		cur.Points = append(cur.Points, TrendPoint{At: time.Unix(at, 0).UTC(), Min: lo.Float64, Avg: avg.Float64, Max: hi.Float64})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if cur != nil {
		return fn(cur)
	}
	return nil
}
