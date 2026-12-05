package db

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// publishedLedger is testdata/public-main-d6f730e.json: the migrations public
// main applied at that commit, by number, name and SHA-256. A database
// created by that release records exactly these rows.
type publishedLedger struct {
	Commit     string `json:"commit"`
	Migrations []struct {
		Version int    `json:"version"`
		Name    string `json:"name"`
		SHA256  string `json:"sha256"`
	} `json:"migrations"`
}

func readPublishedLedger(t *testing.T) publishedLedger {
	t.Helper()
	raw, err := os.ReadFile("testdata/public-main-d6f730e.json")
	if err != nil {
		t.Fatal(err)
	}
	var l publishedLedger
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	if len(l.Migrations) != 20 {
		t.Fatalf("published ledger has %d migrations; public main d6f730e applied 20", len(l.Migrations))
	}
	return l
}

// description is a migration name without its number:
// "0020_r1_approval_config_order.sql" is "r1_approval_config_order".
func description(name string) string {
	_, rest, _ := strings.Cut(name, "_")
	return strings.TrimSuffix(rest, ".sql")
}

// Every migration a published release applied stays in the build with the
// bytes that release applied. A build that drops one cannot continue a
// database the published release created, and a fresh database would lack
// what that migration creates; a build that changes one rewrites history.
//
// A published migration is matched by description and checksum. A file that
// keeps a published name must also keep its bytes.
func TestPublishedMigrationsAreCarriedByteForByte(t *testing.T) {
	migs, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Migration{}
	byDescription := map[string]Migration{}
	for _, m := range migs {
		byName[m.Name] = m
		byDescription[description(m.Name)] = m
	}
	l := readPublishedLedger(t)
	for _, p := range l.Migrations {
		if m, ok := byName[p.Name]; ok && m.Checksum != p.SHA256 {
			t.Errorf("%s was changed after public main %.7s applied it: checksum %s, published %s", p.Name, l.Commit, m.Checksum, p.SHA256)
			continue
		}
		m, ok := byDescription[description(p.Name)]
		switch {
		case !ok:
			t.Errorf("%s (public main %.7s) is not in this build: a database that release created cannot be upgraded and a fresh one lacks it", p.Name, l.Commit)
		case m.Checksum != p.SHA256:
			t.Errorf("%s is carried as %s with other bytes: checksum %s, published %s", p.Name, m.Name, m.Checksum, p.SHA256)
		}
	}
}
