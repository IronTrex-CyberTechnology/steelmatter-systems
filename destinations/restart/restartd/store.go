package restartd

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"regexp"

	"github.com/jackc/pgx/v5"
)

//go:embed schema.sql
var schemaSQL string

// Database is a provisioned staging database.
type Database struct {
	Name string
	URL  string
}

var dbNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)

// Provision creates database name on the cluster adminURL reaches, applies
// the schema and records the instance incarnation. The returned URL is the
// admin URL pointed at the new database (the staging service is a single
// disposable login; it holds no Steelmatter credential).
func Provision(ctx context.Context, adminURL, name string) (*Database, error) {
	if !dbNamePattern.MatchString(name) {
		return nil, fmt.Errorf("database name %q must match %s", name, dbNamePattern)
	}
	base, err := url.Parse(adminURL)
	if err != nil || (base.Scheme != "postgres" && base.Scheme != "postgresql") {
		return nil, errors.New("admin URL must be a postgres:// URL")
	}
	admin, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return nil, fmt.Errorf("connect admin: %w", err)
	}
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		return nil, fmt.Errorf("create database: %w", err)
	}
	u := *base
	u.Path = "/" + name
	d := &Database{Name: name, URL: u.String()}
	conn, err := pgx.Connect(ctx, d.URL)
	if err != nil {
		_ = Drop(context.WithoutCancel(ctx), adminURL, d)
		return nil, err
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, schemaSQL); err != nil {
		_ = Drop(context.WithoutCancel(ctx), adminURL, d)
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO restartd.instance (incarnation) VALUES ('restartd-' || substr(md5(random()::text), 1, 12))`); err != nil {
		_ = Drop(context.WithoutCancel(ctx), adminURL, d)
		return nil, err
	}
	return d, nil
}

// Drop removes the database.
func Drop(ctx context.Context, adminURL string, d *Database) error {
	admin, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return err
	}
	defer admin.Close(ctx)
	_, err = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{d.Name}.Sanitize()+" WITH (FORCE)")
	return err
}
