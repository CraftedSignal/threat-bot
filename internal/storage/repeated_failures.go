package storage

import (
	"database/sql"
	"time"
)

func migrateRepeatedFailures(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS repeated_failures (
		operation   TEXT PRIMARY KEY,
		source      TEXT NOT NULL,
		input       TEXT NOT NULL,
		build       TEXT NOT NULL,
		class       TEXT NOT NULL,
		detail      TEXT NOT NULL,
		failures    INTEGER NOT NULL,
		first_at    DATETIME NOT NULL,
		last_at     DATETIME NOT NULL,
		retry_at    DATETIME NOT NULL,
		reported_at DATETIME NOT NULL
	)`)
	return err
}

// RepeatedFailure is the unbroken row of failures of one operation that the
// bot repeats by itself. It ends when the operation succeeds.
type RepeatedFailure struct {
	Operation  string
	Source     string    // the source of the item, if the operation is about one
	Input      string    // the revision of what was tried
	Build      string    // the build that failed last
	Class      string    // the bounded class of the last failure
	Detail     string    // the text of the last failure
	Failures   int       // without those that say nothing about the operation itself
	FirstAt    time.Time // the first failure
	LastAt     time.Time // the last failure
	RetryAt    time.Time // the operation rests until then
	ReportedAt time.Time // the last time a person was told; zero if never
}

// RepeatedFailures returns every recorded failure.
func (d *DB) RepeatedFailures() ([]RepeatedFailure, error) {
	rows, err := d.db.Query(`SELECT operation, source, input, build, class, detail, failures, first_at, last_at, retry_at, reported_at FROM repeated_failures`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var failures []RepeatedFailure
	for rows.Next() {
		var f RepeatedFailure
		if err := rows.Scan(&f.Operation, &f.Source, &f.Input, &f.Build, &f.Class, &f.Detail, &f.Failures, &f.FirstAt, &f.LastAt, &f.RetryAt, &f.ReportedAt); err != nil {
			return nil, err
		}
		failures = append(failures, f)
	}
	return failures, rows.Err()
}

// SaveRepeatedFailure replaces the record of f.Operation.
func (d *DB) SaveRepeatedFailure(f RepeatedFailure) error {
	_, err := d.db.Exec(`INSERT OR REPLACE INTO repeated_failures
		(operation, source, input, build, class, detail, failures, first_at, last_at, retry_at, reported_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.Operation, f.Source, f.Input, f.Build, f.Class, f.Detail, f.Failures, f.FirstAt.UTC(), f.LastAt.UTC(), f.RetryAt.UTC(), f.ReportedAt.UTC())
	return err
}

// DeleteRepeatedFailure removes the record of operation.
func (d *DB) DeleteRepeatedFailure(operation string) error {
	_, err := d.db.Exec(`DELETE FROM repeated_failures WHERE operation = ?`, operation)
	return err
}

// PruneRepeatedFailures removes the records that had no failure since before:
// nobody repeats that work any more.
func (d *DB) PruneRepeatedFailures(before time.Time) error {
	_, err := d.db.Exec(`DELETE FROM repeated_failures WHERE last_at < ?`, before.UTC())
	return err
}
