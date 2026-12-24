// Command kuvelon-leak runs one config-driven pass and prints a single
// aggregate JSON line. It never prints targets, snippets, or credentials.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const userAgent = "Kuvelon-Leak/0.1 (EazyWhale; +https://github.com/lonion-1/kuvelon-leak)"

type Pattern struct {
	ID       string
	Regex    *regexp.Regexp
	Severity string
}

type Config struct {
	Orgs               []string
	Domains            []string
	EmailDomains       []string
	ProjectNames       []string
	Extensions         []string
	SensitiveFilenames []string
	Templates          []string
	Patterns           []Pattern
	RequestsPerMinute  int
	MaxQueries         int
	MaxResultsPerQuery int
	MaxRetries         int
	ExpiresAt          time.Time
}

type Scope struct {
	Slot      string `json:"slot"`
	Status    string `json:"status"`
	ExpiresAt string `json:"expires_at"`
}

type Event struct {
	Source      string `json:"source"`
	Repo        string `json:"repo"`
	Path        string `json:"path"`
	Commit      string `json:"commit,omitempty"`
	PatternID   string `json:"pattern_id"`
	Severity    string `json:"severity"`
	Score       int    `json:"score"`
	Fingerprint string `json:"fingerprint"`
	FirstSeen   string `json:"first_seen"`
	Slot        string `json:"slot"`
	RunID       string `json:"run_id"`
}

func tomlArray(src, key string) []string {
	re := regexp.MustCompile(`(?ms)^` + key + `\s*=\s*\[(.*?)\]`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		return nil
	}
	var out []string
	for _, s := range regexp.MustCompile(`"([^"]*)"|'([^']*)'`).FindAllStringSubmatch(m[1], -1) {
		v := s[1]
		if v == "" {
			v = s[2]
		}
		out = append(out, v)
	}
	return out
}

func tomlInt(src, key string, def int) int {
	re := regexp.MustCompile(`(?m)^` + key + `\s*=\s*(\d+)`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		return def
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return def
	}
	return n
}

func parseConfig(src string) (*Config, error) {
	c := &Config{
		Orgs:               tomlArray(src, "orgs"),
		Domains:            tomlArray(src, "domains"),
		EmailDomains:       tomlArray(src, "email_domains"),
		ProjectNames:       tomlArray(src, "project_names"),
		Extensions:         tomlArray(src, "extensions"),
		SensitiveFilenames: tomlArray(src, "sensitive_filenames"),
		Templates:          tomlArray(src, "templates"),
		RequestsPerMinute:  tomlInt(src, "requests_per_minute", 10),
		MaxQueries:         tomlInt(src, "max_queries_per_run", 200),
		MaxResultsPerQuery: tomlInt(src, "max_results_per_query", 100),
		MaxRetries:         tomlInt(src, "max_retries", 2),
	}
	if c.RequestsPerMinute > 10 {
		c.RequestsPerMinute = 10 // hard cap, config may only lower it
	}
	if c.RequestsPerMinute < 1 {
		c.RequestsPerMinute = 1
	}
	if m := regexp.MustCompile(`(?m)^expires_at\s*=\s*(\S+)`).FindStringSubmatch(src); m != nil {
		if t, err := time.Parse(time.RFC3339, m[1]); err == nil {
			c.ExpiresAt = t
		}
	}
	for _, block := range strings.Split(src, "[[patterns]]")[1:] {
		id := regexp.MustCompile(`(?m)^id\s*=\s*"([^"]+)"`).FindStringSubmatch(block)
		rx := regexp.MustCompile("(?m)^regex\\s*=\\s*'([^']+)'").FindStringSubmatch(block)
		sev := regexp.MustCompile(`(?m)^severity\s*=\s*"([^"]+)"`).FindStringSubmatch(block)
		if id == nil || rx == nil {
			continue
		}
		compiled, err := regexp.Compile(rx[1])
		if err != nil {
			return nil, fmt.Errorf("bad_pattern")
		}
		s := "P2"
		if sev != nil {
			s = sev[1]
		}
		c.Patterns = append(c.Patterns, Pattern{ID: id[1], Regex: compiled, Severity: s})
	}
	if len(c.Templates) == 0 || len(c.Patterns) == 0 {
		return nil, fmt.Errorf("bad_config")
	}
	return c, nil
}

func generateQueries(c *Config) []string {
	seen := map[string]bool{}
	var out []string
	add := func(q string) {
		if q != "" && !seen[q] && len(out) < c.MaxQueries {
			seen[q] = true
			out = append(out, q)
		}
	}
	for _, tpl := range c.Templates {
		switch {
		case strings.Contains(tpl, "{org}") && strings.Contains(tpl, "{filename}"):
			for _, o := range c.Orgs {
				for _, f := range c.SensitiveFilenames {
					add(strings.NewReplacer("{org}", o, "{filename}", f).Replace(tpl))
				}
			}
		case strings.Contains(tpl, "{filename}") && strings.Contains(tpl, "{domain}"):
			for _, f := range c.SensitiveFilenames {
				for _, d := range c.Domains {
					add(strings.NewReplacer("{filename}", f, "{domain}", d).Replace(tpl))
				}
			}
		case strings.Contains(tpl, "{filename}") && strings.Contains(tpl, "{email_domain}"):
			for _, f := range c.SensitiveFilenames {
				for _, d := range c.EmailDomains {
					add(strings.NewReplacer("{filename}", f, "{email_domain}", d).Replace(tpl))
				}
			}
		case strings.Contains(tpl, "{ext}"):
			for _, e := range c.Extensions {
				for _, d := range c.Domains {
					add(strings.NewReplacer("{ext}", strings.TrimPrefix(e, "."), "{domain}", d).Replace(tpl))
				}
			}
		case strings.Contains(tpl, "{project}"):
			for _, p := range c.ProjectNames {
				add(strings.ReplaceAll(tpl, "{project}", p))
			}
		}
	}
	sort.Strings(out)
	return out
}

type client struct {
	token string
	hc    *http.Client
}

func (cl *client) do(method, u string, body []byte, accept string) (int, http.Header, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, u, rdr)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("request_build_failed")
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", accept)
	if cl.token != "" {
		req.Header.Set("Authorization", "Bearer "+cl.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cl.hc.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("request_failed")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("read_failed")
	}
	return resp.StatusCode, resp.Header, data, nil
}

func (cl *client) getRaw(repo, path string) ([]byte, error) {
	u := "https://api.github.com/repos/" + repo + "/contents/" + path
	code, _, data, err := cl.do("GET", u, nil, "application/vnd.github.raw+json")
	if err != nil || code != 200 {
		return nil, fmt.Errorf("fetch_failed")
	}
	return data, nil
}

func (cl *client) putFile(repo, path string, content []byte, message string) error {
	payload, _ := json.Marshal(map[string]string{
		"message": message,
		"content": base64.StdEncoding.EncodeToString(content),
	})
	u := "https://api.github.com/repos/" + repo + "/contents/" + path
	code, _, _, err := cl.do("PUT", u, payload, "application/vnd.github+json")
	if err != nil || (code != 200 && code != 201) {
		return fmt.Errorf("push_failed")
	}
	return nil
}

type searchItem struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	SHA        string `json:"sha"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	TextMatches []struct {
		Fragment string `json:"fragment"`
	} `json:"text_matches"`
}

func fingerprint(key []byte, parts ...string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(mac.Sum(nil))
}

var downrankPaths = []string{"test/", "tests/", "example/", "examples/", "docs/", "sample/", "mock/", "fixture/", "template/", "node_modules/"}
var placeholderValues = []string{"YOUR_API_KEY", "changeme", "placeholder", "xxxxxxxx"}

func scoreEvent(c *Config, item searchItem, patternMatch bool) int {
	score := 0
	if patternMatch {
		score += 50
	}
	for _, f := range c.SensitiveFilenames {
		if strings.HasSuffix(item.Path, f) {
			score += 20
			break
		}
	}
	for _, p := range downrankPaths {
		if strings.Contains(item.Path, p) {
			score -= 20
			break
		}
	}
	return score
}

func severityFor(score int, patternSeverity string) string {
	if score >= 80 {
		return "P1"
	}
	if score >= 50 {
		if patternSeverity == "P1" {
			return "P2"
		}
		return patternSeverity
	}
	return "P3"
}

// search runs queries at the configured rate. Fragments are matched in
// memory only and never leave this process.
func (cl *client) search(c *Config, queries []string, hmacKey []byte, slot, runID string) ([]Event, int, error) {
	interval := time.Minute / time.Duration(c.RequestsPerMinute)
	var events []Event
	rateLimited := 0
	seenEvent := map[string]bool{}
	now := time.Now().UTC().Format(time.RFC3339)
	for i, q := range queries {
		if i > 0 {
			time.Sleep(interval)
		}
		u := "https://api.github.com/search/code?q=" + url.QueryEscape(q) +
			"&per_page=" + strconv.Itoa(c.MaxResultsPerQuery)
		var items []searchItem
		for attempt := 0; ; attempt++ {
			code, hdr, data, err := cl.do("GET", u, nil, "application/vnd.github.text-match+json")
			if err != nil {
				return events, rateLimited, err
			}
			if code == 403 || code == 429 {
				rateLimited++
				if attempt >= c.MaxRetries {
					break
				}
				wait := interval
				if ra := hdr.Get("Retry-After"); ra != "" {
					if secs, err := strconv.Atoi(ra); err == nil {
						wait = time.Duration(secs) * time.Second
					}
				}
				time.Sleep(wait)
				continue
			}
			if code != 200 {
				return events, rateLimited, fmt.Errorf("search_failed")
			}
			var resp struct {
				Items []searchItem `json:"items"`
			}
			if err := json.Unmarshal(data, &resp); err != nil {
				return events, rateLimited, fmt.Errorf("search_parse_failed")
			}
			items = resp.Items
			break
		}
		for _, item := range items {
			matched := false
			for _, tm := range item.TextMatches {
				for _, pat := range c.Patterns {
					secret := pat.Regex.FindString(tm.Fragment)
					if secret == "" {
						continue
					}
					skip := false
					for _, ph := range placeholderValues {
						if strings.Contains(secret, ph) {
							skip = true
						}
					}
					if skip {
						continue
					}
					matched = true
					fp := fingerprint(hmacKey, pat.ID, secret)
					key := item.Repository.FullName + "|" + item.Path + "|" + pat.ID + "|" + fp
					if seenEvent[key] {
						continue
					}
					seenEvent[key] = true
					score := scoreEvent(c, item, true) + 30 // query already scope-bound
					events = append(events, Event{
						Source: "github_code", Repo: item.Repository.FullName, Path: item.Path,
						Commit: item.SHA, PatternID: pat.ID, Severity: severityFor(score, pat.Severity),
						Score: score, Fingerprint: fp, FirstSeen: now, Slot: slot, RunID: runID,
					})
				}
			}
			if !matched {
				score := scoreEvent(c, item, false) + 30
				if score < 50 {
					continue
				}
				fp := fingerprint(hmacKey, "sensitive_filename", item.Repository.FullName, item.Path)
				key := item.Repository.FullName + "|" + item.Path + "|sensitive_filename|" + fp
				if seenEvent[key] {
					continue
				}
				seenEvent[key] = true
				events = append(events, Event{
					Source: "github_code", Repo: item.Repository.FullName, Path: item.Path,
					Commit: item.SHA, PatternID: "sensitive_filename", Severity: severityFor(score, "P2"),
					Score: score, Fingerprint: fp, FirstSeen: now, Slot: slot, RunID: runID,
				})
			}
		}
	}
	return events, rateLimited, nil
}

func aggregate(fields map[string]any) {
	data, _ := json.Marshal(fields)
	fmt.Println(string(data))
}

func newRunID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b)
}

func main() {
	configPath := flag.String("config", "", "local config path (dry-run)")
	scopePath := flag.String("scope", "", "local scope path (dry-run)")
	dryRun := flag.Bool("dry-run", false, "generate queries only, zero network search")
	flag.Bool("silent", false, "aggregate output only (default behavior)")
	flag.Parse()

	runID := newRunID()
	var cfgSrc, scopeSrc []byte
	var vaultRepo, rawRepo, folder string
	token := os.Getenv("A")
	cl := &client{token: token, hc: &http.Client{Timeout: 60 * time.Second}}

	if *configPath != "" {
		var err error
		if cfgSrc, err = os.ReadFile(*configPath); err != nil {
			aggregate(map[string]any{"status": "config_unreadable", "run_id": runID})
			os.Exit(2)
		}
		if *scopePath != "" {
			scopeSrc, _ = os.ReadFile(*scopePath)
		}
	} else {
		parts := strings.Fields(os.Getenv("C"))
		if token == "" || os.Getenv("B") == "" || os.Getenv("D") == "" || len(parts) != 3 {
			aggregate(map[string]any{"status": "not_configured", "run_id": runID})
			os.Exit(2)
		}
		vaultRepo, rawRepo, folder = parts[0], parts[1], parts[2]
		var err error
		if cfgSrc, err = cl.getRaw(vaultRepo, folder+"/leak.toml"); err != nil {
			aggregate(map[string]any{"status": "config_fetch_failed", "run_id": runID})
			os.Exit(2)
		}
		if scopeSrc, err = cl.getRaw(vaultRepo, folder+"/scope.json"); err != nil {
			aggregate(map[string]any{"status": "scope_fetch_failed", "run_id": runID})
			os.Exit(2)
		}
	}

	cfg, err := parseConfig(string(cfgSrc))
	if err != nil {
		aggregate(map[string]any{"status": "bad_config", "run_id": runID})
		os.Exit(2)
	}
	var scope Scope
	_ = json.Unmarshal(scopeSrc, &scope)
	if scope.Slot == "" {
		scope.Slot = "default"
	}
	queries := generateQueries(cfg)

	if *dryRun {
		aggregate(map[string]any{
			"status": "dry_run", "run_id": runID, "queries": len(queries),
			"patterns": len(cfg.Patterns), "requests_per_minute": cfg.RequestsPerMinute,
			"scope_status": scope.Status, "user_agent": userAgent,
		})
		return
	}

	// Fail-closed: no signed, unexpired authorization means zero search.
	expired := !cfg.ExpiresAt.IsZero() && time.Now().After(cfg.ExpiresAt)
	if scope.Status != "SIGNED" || expired {
		aggregate(map[string]any{"status": "blocked_scope", "run_id": runID, "queries": 0, "findings": 0})
		os.Exit(2)
	}

	events, rateLimited, err := cl.search(cfg, queries, []byte(os.Getenv("D")), scope.Slot, runID)
	if err != nil {
		aggregate(map[string]any{"status": "search_failed", "run_id": runID, "queries": len(queries), "findings": len(events)})
		os.Exit(1)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	enc := json.NewEncoder(gz)
	for _, ev := range events {
		_ = enc.Encode(ev)
	}
	_ = gz.Close()
	digest := sha256.Sum256(buf.Bytes())

	if _, err := exec.LookPath("age"); err != nil {
		aggregate(map[string]any{"status": "age_missing", "run_id": runID, "findings": len(events)})
		os.Exit(1)
	}
	if !strings.HasPrefix(strings.TrimSpace(os.Getenv("B")), "age1") {
		aggregate(map[string]any{"status": "bad_recipient", "run_id": runID, "findings": len(events)})
		os.Exit(1)
	}
	ageCmd := exec.Command("age", "-r", strings.TrimSpace(os.Getenv("B")))
	ageCmd.Stdin = bytes.NewReader(buf.Bytes())
	var cipher bytes.Buffer
	ageCmd.Stdout = &cipher
	if err := ageCmd.Run(); err != nil {
		aggregate(map[string]any{"status": "encrypt_failed", "run_id": runID, "findings": len(events)})
		os.Exit(1)
	}

	date := time.Now().UTC().Format("2006-01-02")
	base := "Kuvelon-Leak/raw/" + scope.Slot + "/" + date + "/" + runID
	meta, _ := json.Marshal(map[string]any{
		"run_id": runID, "slot": scope.Slot, "queries": len(queries),
		"findings": len(events), "rate_limited": rateLimited,
		"sha256_gz": hex.EncodeToString(digest[:]),
	})
	for path, content := range map[string][]byte{
		base + ".jsonl.gz.age": cipher.Bytes(),
		base + ".sha256":       []byte(hex.EncodeToString(digest[:]) + "\n"),
		base + ".meta.json":    append(meta, '\n'),
	} {
		if err := cl.putFile(rawRepo, path, content, "run "+runID); err != nil {
			aggregate(map[string]any{"status": "push_failed", "run_id": runID, "findings": len(events)})
			os.Exit(1)
		}
	}

	counts := map[string]int{"P1": 0, "P2": 0, "P3": 0}
	for _, ev := range events {
		counts[ev.Severity]++
	}
	aggregate(map[string]any{
		"status": "ok", "run_id": runID, "queries": len(queries),
		"findings": len(events), "p1": counts["P1"], "p2": counts["P2"], "p3": counts["P3"],
		"rate_limited": rateLimited,
	})
}
