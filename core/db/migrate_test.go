package db

import (
	"context"
	"testing"
)

func TestEmbeddedMigrationsAreContiguousAndChecksummed(t *testing.T) {
	migs, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migs) == 0 {
		t.Fatal("no embedded migrations")
	}
	for _, m := range migs {
		if len(m.Checksum) != 64 {
			t.Fatalf("migration %s checksum %q", m.Name, m.Checksum)
		}
	}
}

func TestMigrationSequencePreservesModuleAllocations(t *testing.T) {
	base := make([]Migration, 28)
	for i := range base {
		base[i].Version = i + 1
	}
	base[26].Name = "0027_m2_access_ops.sql"
	// A build may omit version 27 and its companion 31, never another base version.
	without := append(append([]Migration{}, base[:26]...), base[27])
	if err := checkMigrationSequence(without); err != nil {
		t.Fatal(err)
	}
	if err := checkMigrationSequence(append(append([]Migration{}, base[:25]...), base[26:]...)); err == nil {
		t.Fatal("accepted a build without base migration 26")
	}
	assurance := Migration{Version: 29, Name: "0029_m3_assurance.sql"}
	risk := Migration{Version: 30, Name: "0030_m4_risk.sql"}
	upgrade := Migration{Version: 31, Name: "0031_m2_authority_boundaries.sql"}
	for _, tail := range [][]Migration{{upgrade}, {assurance, upgrade}, {assurance, risk, upgrade}} {
		if err := checkMigrationSequence(append(base, tail...)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tail := range [][]Migration{{{Version: 29, Name: "0029_unrelated.sql"}}, {{Version: 32}}} {
		if err := checkMigrationSequence(append(base, tail...)); err == nil {
			t.Fatalf("accepted conflicting or unallocated migration sequence %v", tail)
		}
	}
	if err := checkMigrationSequence([]Migration{{Version: 1}, {Version: 3}}); err == nil {
		t.Fatal("accepted missing historical migration")
	}
}

func TestCreateLoginRoleRejectsNonGeneratedPassword(t *testing.T) {
	for _, pw := range []string{"", "x' SUPERUSER --", "ABCDEF"} {
		if err := CreateLoginRole(context.Background(), nil, "r", pw, GroupExecutor); err == nil {
			t.Errorf("password %q accepted", pw)
		}
	}
}

func TestRandomPasswordIsHex(t *testing.T) {
	pw, err := RandomPassword()
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != 64 || !isHex(pw) {
		t.Fatalf("password shape %d chars", len(pw))
	}
}
