package db

import (
	"strings"
	"testing"
)

func TestNoTransactionStatements(t *testing.T) {
	sql := NoTransaction + `
-- a comment
CREATE INDEX CONCURRENTLY IF NOT EXISTS a_ws ON a (workspace_id) WHERE x;
CREATE INDEX CONCURRENTLY IF NOT EXISTS b_ws
  ON b (workspace_id) WHERE y;
`
	got := noTransactionStatements(sql)
	if len(got) != 2 || got[0] != "CREATE INDEX CONCURRENTLY IF NOT EXISTS a_ws ON a (workspace_id) WHERE x;" ||
		!strings.Contains(got[1], "ON b (workspace_id) WHERE y;") {
		t.Fatalf("statements: %q", got)
	}
	if m := concurrentIndex.FindStringSubmatch(got[1]); m == nil || m[1] != "b_ws" {
		t.Errorf("index name: %v", m)
	}
	if concurrentIndex.MatchString("CREATE INDEX a ON b (c);") {
		t.Error("a plain index matched")
	}
}
