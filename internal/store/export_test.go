package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// SetSearchTiming sets the search's statement timeout and budget and a
// function run in each group's savepoint before the group, and returns a
// function that restores them.
func SetSearchTiming(statement, budget time.Duration, before func(ctx context.Context, group string, tx pgx.Tx) error) func() {
	st, bu, be := searchStatementTimeout, searchBudget, searchBeforeGroup
	searchStatementTimeout, searchBudget, searchBeforeGroup = statement, budget, before
	return func() { searchStatementTimeout, searchBudget, searchBeforeGroup = st, bu, be }
}

// SetAfterPriorityChunk installs a function run after each committed chunk
// of a prioritisation pass, and returns a function that removes it.
func SetAfterPriorityChunk(f func(written int) error) func() {
	afterPriorityChunk = f
	return func() { afterPriorityChunk = nil }
}

// ApplyExceptionsSQL is the statement that applies ignore rules.
func ApplyExceptionsSQL(cond string) string { return applyExceptionsSQL(cond) }
