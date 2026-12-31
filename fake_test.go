package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

// fake is a small GitHub. It keeps issues as GitHub does and answers as its documentation says, so a test looks at what is there afterwards and
// not only at what was sent.
type fake struct {
	*httptest.Server
	t       *testing.T
	mu      sync.Mutex
	repos   map[string]*fakeRepo
	emails  map[string]string // the address of a commit → the account
	profile map[string]string // an account → the address on its profile
	runs    []map[string]any
	flows   []map[string]any
	calls   []string // "METHOD path"
	bodies  []string
	answer  func(w http.ResponseWriter, r *http.Request) bool // true: it has answered
}

type fakeRepo struct {
	Private, Archived, NoIssues, NoPush bool
	People                              []string
	Labels                              []string
	Issues                              []map[string]any
	Comments                            map[int][]string
	Unindexed                           bool // the search does not know its issues yet
}

func newFake(t *testing.T) *fake {
	f := &fake{t: t, repos: map[string]*fakeRepo{"acme/security": {Private: true, People: []string{"robin", "sam"}, Labels: []string{"rampart", "bug", "severity: high"}}},
		emails: map[string]string{}, profile: map[string]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fake) count(prefix string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fake) lastBody() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out map[string]any
	_ = json.Unmarshal([]byte(f.bodies[len(f.bodies)-1]), &out)
	return out
}

func (f *fake) repoJSON(name string) map[string]any {
	r := f.repos[name]
	return map[string]any{"full_name": name, "html_url": "https://github.com/" + name, "private": r.Private, "archived": r.Archived, "has_issues": !r.NoIssues, "default_branch": "trunk"}
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	if len(raw) > 0 {
		f.bodies = append(f.bodies, string(raw))
	}
	say := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if v != nil {
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	no := func(code int, msg string) { say(code, map[string]string{"message": msg}) }
	if f.answer != nil && f.answer(w, r) {
		return
	}
	if r.Header.Get("Authorization") != "Bearer t0ken" {
		no(401, "Bad credentials")
		return
	}
	var in map[string]any
	_ = json.Unmarshal(raw, &in)
	q := r.URL.Query()
	switch r.URL.Path {
	case "/user":
		say(200, map[string]string{"login": "tickets-of-acme"})
		return
	case "/user/repos":
		var out []any
		for _, n := range f.names() {
			out = append(out, f.repoJSON(n))
		}
		if q.Get("page") != "1" {
			out = []any{}
		}
		say(200, out)
		return
	case "/search/users":
		items := []any{}
		for login, mail := range f.profile {
			if strings.Contains(q.Get("q"), `"`+mail+`"`) {
				items = append(items, map[string]string{"login": login})
			}
		}
		say(200, map[string]any{"total_count": len(items), "items": items})
		return
	case "/search/issues":
		label, rest, _ := strings.Cut(strings.TrimPrefix(q.Get("q"), `"`), `"`)
		items := []any{}
		for _, n := range f.names() {
			if f.repos[n].Unindexed || !strings.Contains(rest, "user:"+strings.SplitN(n, "/", 2)[0]) {
				continue
			}
			for _, i := range f.repos[n].Issues {
				if strings.Contains(i["body"].(string), label) {
					items = append(items, i)
				}
			}
		}
		say(200, map[string]any{"items": items})
		return
	}
	if login, ok := strings.CutPrefix(r.URL.Path, "/users/"); ok {
		say(200, map[string]string{"login": login, "email": f.profile[login]})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/repos/"), "/")
	name := parts[0] + "/" + parts[min(1, len(parts)-1)]
	repo := f.repos[name]
	if repo == nil {
		no(404, "Not Found")
		return
	}
	rest := strings.Join(parts[2:], "/")
	switch {
	case rest == "":
		say(200, f.repoJSON(name))
	case rest == "labels":
		var out []any
		for _, l := range repo.Labels {
			out = append(out, map[string]string{"name": l})
		}
		say(200, out)
	case rest == "assignees":
		var out []any
		for _, p := range repo.People {
			out = append(out, map[string]string{"login": p, "type": "User"})
		}
		say(200, append(out, map[string]string{"login": "helper[bot]", "type": "Bot"}))
	case strings.HasPrefix(rest, "assignees/"):
		if slices.Contains(repo.People, parts[3]) {
			say(204, nil)
		} else {
			no(404, "Not Found")
		}
	case rest == "commits":
		out := []any{}
		if who := f.emails[q.Get("author")]; who != "" {
			kind := "User"
			if strings.HasSuffix(who, "[bot]") {
				kind = "Bot"
			}
			out = append(out, map[string]any{"commit": map[string]any{"author": map[string]string{"email": q.Get("author")}}, "author": map[string]string{"login": who, "type": kind}})
		}
		say(200, out)
	case rest == "issues" && r.Method == http.MethodPost:
		if repo.NoIssues {
			no(410, "Issues has been disabled in this repository.")
			return
		}
		n := len(repo.Issues) + 1
		i := map[string]any{"number": n, "title": in["title"], "body": in["body"], "state": "open", "state_reason": nil, "created_at": fmt.Sprintf("2026-12-01T10:%02d:00Z", n%60),
			"html_url": fmt.Sprintf("https://github.com/%s/issues/%d", name, n), "repository_url": f.URL + "/repos/" + name}
		if !repo.NoPush { // GitHub drops them without a word when the account may not push
			i["labels"], i["assignees"] = named(in["labels"], "name"), named(in["assignees"], "login")
		}
		repo.Issues = append(repo.Issues, i)
		say(201, i)
	case rest == "issues":
		out := []any{}
		for n := len(repo.Issues) - 1; n >= 0 && len(out) < 100; n-- {
			i := repo.Issues[n]
			if (q.Get("state") == "all" || i["state"] == "open") && (q.Get("labels") == "" || labelled(i, q.Get("labels"))) {
				out = append(out, i)
			}
		}
		say(200, out)
	case parts[2] == "issues":
		n, _ := strconv.Atoi(parts[3])
		if n < 1 || n > len(repo.Issues) || repo.Issues[n-1] == nil {
			no(404, "Not Found")
			return
		}
		i := repo.Issues[n-1]
		switch {
		case len(parts) == 5 && parts[4] == "comments":
			if repo.Comments == nil {
				repo.Comments = map[int][]string{}
			}
			repo.Comments[n] = append(repo.Comments[n], in["body"].(string))
			say(201, map[string]any{})
		case len(parts) == 5 && parts[4] == "labels":
			i["labels"] = append(i["labels"].([]any), named(in["labels"], "name")...)
			say(200, i["labels"])
		case r.Method == http.MethodPatch:
			for k, v := range in {
				if k == "assignees" {
					v = named(v, "login")
				}
				i[k] = v
			}
			say(200, i)
		default:
			say(200, i)
		}
	case rest == "actions/runs":
		say(200, map[string]any{"workflow_runs": f.runs})
	case rest == "actions/workflows":
		say(200, map[string]any{"workflows": f.flows})
	case parts[2] == "actions":
		say(204, nil)
	default:
		no(404, "Not Found")
	}
}

func (f *fake) names() []string {
	var out []string
	for n := range f.repos {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func named(v any, key string) []any {
	out := []any{}
	list, _ := v.([]any)
	for _, x := range list {
		out = append(out, map[string]any{key: x})
	}
	return out
}

func labelled(i map[string]any, label string) bool {
	all, _ := i["labels"].([]any)
	return slices.ContainsFunc(all, func(l any) bool { return l.(map[string]any)["name"] == label })
}

// target is what Rampart sends for a connection to this GitHub.
func (f *fake) target(more ...string) *trackerv1.TargetContext {
	cfg := map[string]any{"repository": "acme/security", "apiBaseUrl": f.URL}
	for i := 0; i+1 < len(more); i += 2 {
		var v any
		if json.Unmarshal([]byte(more[i+1]), &v) != nil {
			v = more[i+1]
		}
		cfg[more[i]] = v
	}
	raw, _ := json.Marshal(cfg)
	return &trackerv1.TargetContext{ConfigJson: raw, Secrets: map[string]string{"credentials": "t0ken"}}
}

const label = "rampart-f-0123456789abcdef0123456789abcdef"

func finding() *trackerv1.IssuePayload {
	return &trackerv1.IssuePayload{Title: "SQL injection in  search", Description: "User input reaches a query.", Severity: "high", RiskScore: 81, RiskBand: "critical",
		AppName: "shop", Team: "payments", OwnerEmail: "robin@example.com", IdempotencyLabel: label, FindingUrl: "https://rampart.example.com/findings?sel=1", LocationPath: "src/search.go"}
}

func ok(t *testing.T, err error, e *trackerv1.TrackerCallError) {
	t.Helper()
	if err != nil || e != nil {
		t.Fatalf("error %v, %v", err, e)
	}
}

func atNoon(s *server) *time.Time {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s.gh.now = func() time.Time { return now }
	return &now
}
