package main

import (
	"os"
	"strings"
	"testing"
)

func TestParseAndQueries(t *testing.T) {
	src, err := os.ReadFile("../kuvelon-leak-vault/Kuvelon-Leak/leak.toml")
	if err != nil {
		t.Skip("vault config not present locally")
	}
	cfg, err := parseConfig(string(src))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RequestsPerMinute != 10 {
		t.Fatalf("rpm=%d", cfg.RequestsPerMinute)
	}
	if len(cfg.Patterns) != 6 {
		t.Fatalf("patterns=%d", len(cfg.Patterns))
	}
	q := generateQueries(cfg)
	if len(q) == 0 || len(q) > cfg.MaxQueries {
		t.Fatalf("queries=%d", len(q))
	}
	for _, query := range q {
		if strings.Contains(query, "{") {
			t.Fatalf("unresolved placeholder: %s", query)
		}
	}
}

func TestFingerprintStableAndOpaque(t *testing.T) {
	a := fingerprint([]byte("k"), "aws_access_key", "AKIAEXAMPLEEXAMPLE")
	b := fingerprint([]byte("k"), "aws_access_key", "AKIAEXAMPLEEXAMPLE")
	if a != b || strings.Contains(a, "AKIA") || len(a) != 64 {
		t.Fatalf("fingerprint=%s", a)
	}
}

func TestPatternMatch(t *testing.T) {
	src, err := os.ReadFile("../kuvelon-leak-vault/Kuvelon-Leak/leak.toml")
	if err != nil {
		t.Skip("vault config not present locally")
	}
	cfg, _ := parseConfig(string(src))
	found := false
	for _, p := range cfg.Patterns {
		if p.ID == "db_url_with_credentials" && p.Regex.MatchString("postgres://user:pass@host/db") {
			found = true
		}
		if p.ID == "db_url_with_credentials" && p.Regex.MatchString("postgres://host/db") {
			t.Fatal("bare scheme must not match")
		}
	}
	if !found {
		t.Fatal("db url pattern did not match")
	}
}
