package storage

import (
	"database/sql"
	"fmt"

	"gopkg.in/yaml.v3"
)

// DraftCandidateOwnership separates runnable ordinary work from terminal
// operator review. Both exclude automatic corrections; reviewed native
// maintenance excludes runnable work. Accepted YAML escapes/aliases have the
// same identity as the pipeline's normal decoder, so raw text is no filter.
type DraftCandidateOwnership struct{ Active, Review bool }
type candidateOwnershipQuery interface {
	Query(string, ...any) (*sql.Rows, error)
}

func readDraftCandidateOwners(query candidateOwnershipQuery) (map[string]DraftCandidateOwnership, error) {
	rows, err := query.Query(`SELECT payload FROM processing_checkpoints`)
	if err != nil {
		return nil, err
	}
	defer discardClose(rows)
	owners := map[string]DraftCandidateOwnership{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var cp struct {
			RebuildDraftID, MergeDraftID string
			ReviewHold                   bool
		}
		if err := yaml.Unmarshal([]byte(raw), &cp); err != nil {
			return nil, fmt.Errorf("candidate target ownership metadata is malformed: %w", err)
		}
		for _, id := range []string{cp.RebuildDraftID, cp.MergeDraftID} {
			if id == "" {
				continue
			}
			owner := owners[id]
			if cp.ReviewHold {
				owner.Review = true
			} else {
				owner.Active = true
			}
			owners[id] = owner
		}
	}
	return owners, rows.Err()
}
func draftCandidateOwnership(tx *sql.Tx, id string) (active, review bool, err error) {
	owners, err := readDraftCandidateOwners(tx)
	if err != nil {
		return false, false, err
	}
	owner := owners[id]
	return owner.Active, owner.Review, nil
}

// DraftCandidateOwners is one read-only selection snapshot. Admission/apply
// and final settlement independently repeat the decode in their transaction.
func (d *DB) DraftCandidateOwners() (map[string]DraftCandidateOwnership, error) {
	return readDraftCandidateOwners(d.db)
}
