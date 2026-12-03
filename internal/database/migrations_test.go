package database

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

// releasedMigrations is how many migrations a published release has applied. They are history now:
// changing one would leave existing databases different from new ones. Raise it when you release a
// version with new migrations, and update releasedHash to what the test prints.
const (
	releasedMigrations = 26 // v0.1.0
	releasedHash       = "245a7667e984565d6decb5ad3972ebb466de67ea4c468fb0d35506ee0cc7056c"
)

func TestReleasedMigrationsNeverChange(t *testing.T) {
	if len(migrations) < releasedMigrations {
		t.Fatalf("migrations were removed: %d, and %d were released", len(migrations), releasedMigrations)
	}
	sum := sha256.Sum256([]byte(strings.Join(migrations[:releasedMigrations], "\x00")))
	if got := hex.EncodeToString(sum[:]); got != releasedHash {
		t.Fatalf("a released migration changed. Add a new migration instead.\nhash of the first %d: %s", releasedMigrations, got)
	}
}

// During a rolling upgrade, replicas of the previous version keep running on the migrated database,
// so a new migration may only add. To remove something, stop using it in one release, then drop it in a
// later one with a comment on that line: "-- safe: unused since v1.2.0", naming the release that
// stopped using it.
var breaksOlderReplicas = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bDROP\s+(TABLE|COLUMN|INDEX)\b`),
	regexp.MustCompile(`(?i)\bRENAME\b`),
	regexp.MustCompile(`(?i)\bALTER\s+COLUMN\b`),
}

func TestNewMigrationsOnlyAdd(t *testing.T) {
	for i := releasedMigrations; i < len(migrations); i++ {
		for _, line := range strings.Split(migrations[i], "\n") {
			if strings.Contains(line, "-- safe: unused since v") {
				continue
			}
			up := strings.ToUpper(line)
			bad := strings.Contains(up, "ADD COLUMN") && strings.Contains(up, "NOT NULL") && !strings.Contains(up, "DEFAULT")
			for _, re := range breaksOlderReplicas {
				bad = bad || re.MatchString(line)
			}
			if bad {
				t.Errorf("migration %d would break replicas still on the previous version: %q", i+1, strings.TrimSpace(line))
			}
		}
	}
}

func TestTheOnlyAddRuleCatchesWhatItShould(t *testing.T) {
	saved := migrations
	defer func() { migrations = saved }()
	for _, m := range []string{"DROP TABLE x;", "ALTER TABLE x RENAME TO y;", "ALTER TABLE x ALTER COLUMN y TYPE TEXT;", "ALTER TABLE x ADD COLUMN y TEXT NOT NULL;"} {
		migrations = append(saved[:releasedMigrations:releasedMigrations], m)
		inner := &testing.T{}
		TestNewMigrationsOnlyAdd(inner)
		if !inner.Failed() {
			t.Errorf("%q should be refused", m)
		}
	}
	migrations = append(saved[:releasedMigrations:releasedMigrations], "ALTER TABLE x ADD COLUMN y TEXT NOT NULL DEFAULT '';\nCREATE TABLE z (id INTEGER);\nDROP TABLE old; -- safe: unused since v0.2.0")
	inner := &testing.T{}
	TestNewMigrationsOnlyAdd(inner)
	if inner.Failed() {
		t.Error("adding a column with a default and a table, and a marked drop, should pass")
	}
}
