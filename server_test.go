package main

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

var bg = context.Background()

func TestOneTicketFromOpenToClosed(t *testing.T) {
	f, s := newFake(t), newServer()
	f.emails["robin@example.com"] = "robin"
	made, err := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target("labels", `["security"]`), Issue: finding()})
	ok(t, err, made.GetError())
	if made.GetTicketId() != "acme/security#1" || made.GetTicketUrl() != "https://github.com/acme/security/issues/1" {
		t.Fatalf("ticket %q %q", made.GetTicketId(), made.GetTicketUrl())
	}
	i := f.repos["acme/security"].Issues[0]
	if i["title"] != "SQL injection in search" || !labelled(i, "rampart") || !labelled(i, "security") || i["assignees"].([]any)[0].(map[string]any)["login"] != "robin" {
		t.Fatalf("issue %v", i)
	}
	if labelled(i, label) {
		t.Fatal("a label for each ticket fills the repository's list of labels")
	}
	for _, want := range []string{"User input reaches a query.", "**Severity:** high", "**Risk:** 81 (critical)", "**Place:** src/search.go", "https://rampart.example.com/findings?sel=1", "`" + label + "`"} {
		if !strings.Contains(i["body"].(string), want) {
			t.Errorf("the text has no %q:\n%s", want, i["body"])
		}
	}
	if strings.Contains(i["body"].(string), "robin@example.com") {
		t.Error("the text names the owner although the issue is assigned")
	}

	ref := made.GetTicketId()
	c, err := s.Comment(bg, &trackerv1.CommentRequest{Target: f.target(), TicketRef: ref, Body: "seen by @robin"})
	ok(t, err, c.GetError())
	if got := f.repos["acme/security"].Comments[1][0]; got != "seen by @\u200brobin" {
		t.Errorf("comment %q", got)
	}
	cl, err := s.Close(bg, &trackerv1.CloseRequest{Target: f.target(), TicketRef: ref})
	ok(t, err, cl.GetError())
	if i["state"] != "closed" || i["state_reason"] != "completed" {
		t.Fatalf("closed: %v %v", i["state"], i["state_reason"])
	}
	p, err := s.PollStates(bg, &trackerv1.PollStatesRequest{Target: f.target(), TicketRefs: []string{ref, "acme/security#99", "nonsense", "1"}})
	ok(t, err, p.GetError())
	if st := p.GetStates(); len(st) != 4 || !st[0].GetClosed() || st[0].GetResolution() != "completed" || !st[1].GetMissing() || st[1].GetClosed() || !st[2].GetMissing() || !st[3].GetClosed() {
		t.Fatalf("states %v", st)
	}
	r, err := s.Reopen(bg, &trackerv1.ReopenRequest{Target: f.target(), TicketRef: "1"}) // a number alone, as an older container wrote it
	ok(t, err, r.GetError())
	if i["state"] != "open" || i["state_reason"] != "reopened" {
		t.Fatalf("reopened: %v %v", i["state"], i["state_reason"])
	}
}

func TestWhereATicketGoes(t *testing.T) {
	for _, c := range []struct {
		name    string
		mapped  map[string]string
		project string
		want    string
	}{
		{"nothing chosen", nil, "", "acme/security"},
		{"the team's", map[string]string{"team": "acme/pay"}, "", "acme/pay"},
		{"the application's before the team's", map[string]string{"team": "acme/pay", "application": "acme/shop"}, "", "acme/shop"},
		{"a name without an owner", map[string]string{"team": "pay"}, "", "acme/pay"},
		{"defaultProject", nil, "shop", "acme/shop"},
		{"chosen before defaultProject", map[string]string{"team": "acme/pay"}, "shop", "acme/pay"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, s := newFake(t), newServer()
			f.repos["acme/pay"], f.repos["acme/shop"] = &fakeRepo{Private: true}, &fakeRepo{Private: true}
			iss := finding()
			iss.Mapped, iss.Project = c.mapped, c.project
			r, err := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target(), Issue: iss})
			ok(t, err, r.GetError())
			if r.GetTicketId() != c.want+"#1" {
				t.Fatalf("ticket %s, want one in %s", r.GetTicketId(), c.want)
			}
		})
	}
}

// Nothing is opened where strangers read it, or where it cannot be. Whose fault it is decides whether Rampart stops the connection.
func TestTicketsThatAreRefused(t *testing.T) {
	for _, c := range []struct {
		name, repo, want, scope string
		r                       *fakeRepo
	}{
		{"public", "acme/open", "is public", "ticket", &fakeRepo{}},
		{"archived", "acme/old", "archived", "ticket", &fakeRepo{Private: true, Archived: true}},
		{"no issues", "acme/code", "switched off", "ticket", &fakeRepo{Private: true, NoIssues: true}},
		{"no such repository", "acme/typo", "404", "ticket", nil},
		{"not a name", "a/b/c", "owner/name", "ticket", nil},
		{"the repository of the connection", "acme/security", "archived", "", &fakeRepo{Private: true, Archived: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, s := newFake(t), newServer()
			if c.r != nil {
				f.repos[c.repo] = c.r
			}
			iss := finding()
			iss.Mapped = map[string]string{"team": c.repo}
			r, _ := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target(), Issue: iss})
			e := r.GetError()
			if e == nil || !e.GetFatal() || e.GetScope() != c.scope || !strings.Contains(e.GetMessage(), c.want) {
				t.Fatalf("error %v", e)
			}
			if f.count("POST") != 0 {
				t.Fatal("something was opened")
			}
		})
	}
}

func TestPublicOnPurpose(t *testing.T) {
	f, s := newFake(t), newServer()
	f.repos["acme/security"].Private = false
	c, _ := s.Check(bg, &trackerv1.CheckRequest{Target: f.target()})
	if c.GetOk() || c.GetError().GetScope() != "tracker" || !strings.Contains(c.GetError().GetMessage(), "allowPublic") {
		t.Fatalf("check %v", c)
	}
	target := f.target("allowPublic", "true")
	c, _ = s.Check(bg, &trackerv1.CheckRequest{Target: target})
	if !c.GetOk() {
		t.Fatalf("check %v", c)
	}
	r, err := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: target, Issue: finding()})
	ok(t, err, r.GetError())
	if strings.Contains(f.repos["acme/security"].Issues[0]["body"].(string), "robin@example.com") {
		t.Fatal("an e-mail address is in a public issue")
	}
}

func TestCheck(t *testing.T) {
	f, s := newFake(t), newServer()
	c, err := s.Check(bg, &trackerv1.CheckRequest{Target: f.target()})
	ok(t, err, c.GetError())
	if !c.GetOk() || c.GetAccountId() != "tickets-of-acme" { // Rampart leaves out what this account did itself
		t.Fatalf("check %v", c)
	}
	bad := f.target()
	bad.Secrets["credentials"] = "wrong"
	c, _ = s.Check(bg, &trackerv1.CheckRequest{Target: bad})
	if e := c.GetError(); c.GetOk() || e.GetHttpStatus() != 401 || e.GetScope() != "tracker" || !e.GetFatal() || strings.Contains(e.GetMessage(), "wrong") {
		t.Fatalf("check %v", c)
	}
}

func TestFindALostTicket(t *testing.T) {
	marked := func(n int, repo string, f *fake, label string) map[string]any {
		return map[string]any{"number": n, "body": "x\n" + mark(label), "state": "open", "labels": []any{}, "html_url": "h", "repository_url": f.URL + "/repos/" + repo}
	}
	find := func(f *fake, places ...string) (*trackerv1.FindIssueByLabelResponse, *trackerv1.TrackerCallError) {
		r, err := newServer().FindIssueByLabel(bg, &trackerv1.FindIssueByLabelRequest{Target: f.target(), Label: label, Places: places})
		if err != nil {
			f.t.Fatal(err)
		}
		return r, r.GetError()
	}
	t.Run("new, before the search knows it", func(t *testing.T) {
		f := newFake(t)
		f.repos["acme/security"].Unindexed = true
		f.repos["acme/security"].Issues = []map[string]any{marked(1, "acme/security", f, label+"0"), marked(2, "acme/security", f, label)}
		if r, e := find(f); e != nil || r.GetTicketId() != "acme/security#2" {
			t.Fatalf("%v", r)
		}
		if f.count("GET /search") != 0 {
			t.Error("the search was asked for nothing")
		}
	})
	t.Run("in the repository of a team, and one that is gone does not matter", func(t *testing.T) {
		f := newFake(t)
		f.repos["acme/pay"] = &fakeRepo{Private: true, Unindexed: true, Issues: []map[string]any{marked(1, "acme/pay", f, label)}}
		if r, e := find(f, "acme/gone", "pay"); e != nil || r.GetTicketId() != "acme/pay#1" {
			t.Fatalf("%v", r)
		}
	})
	t.Run("older than the newest hundred", func(t *testing.T) {
		f := newFake(t)
		all := []map[string]any{marked(1, "acme/security", f, label)}
		for n := 2; n <= 130; n++ {
			all = append(all, marked(n, "acme/security", f, "rampart-f-other"))
		}
		f.repos["acme/security"].Issues = all
		if r, e := find(f); e != nil || r.GetTicketId() != "acme/security#1" {
			t.Fatalf("%v", r)
		}
	})
	t.Run("a copy of the line in a repository that is not used is not it", func(t *testing.T) {
		f := newFake(t)
		f.repos["acme/other"] = &fakeRepo{Issues: []map[string]any{marked(1, "acme/other", f, label)}}
		if r, e := find(f); e != nil || r.GetFound() {
			t.Fatalf("%v", r)
		}
	})
	t.Run("a pull request that quotes it is not it", func(t *testing.T) {
		f := newFake(t)
		pr := marked(1, "acme/security", f, label)
		pr["pull_request"] = map[string]any{}
		f.repos["acme/security"].Issues, f.repos["acme/security"].Unindexed = []map[string]any{pr}, true
		if r, e := find(f); e != nil || r.GetFound() {
			t.Fatalf("%v", r)
		}
	})
	t.Run("an answer that did not come is an error and not a no", func(t *testing.T) {
		f := newFake(t)
		f.answer = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasPrefix(r.URL.Path, "/search") {
				w.WriteHeader(500)
				return true
			}
			return false
		}
		if r, e := find(f); e == nil || e.GetFatal() || r.GetFound() {
			t.Fatalf("%v", r)
		}
	})
	t.Run("a repository that asks to wait is an error too", func(t *testing.T) {
		f := newFake(t)
		f.answer = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasPrefix(r.URL.Path, "/repos/acme/pay") {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(403)
				return true
			}
			return false
		}
		if _, e := find(f, "acme/pay"); e.GetRetryAfterSeconds() != 7 {
			t.Fatalf("%v", e)
		}
	})
	r, _ := newServer().FindIssueByLabel(bg, &trackerv1.FindIssueByLabelRequest{Target: newFake(t).target(), Label: `x" repo:other/repo "`})
	if r.GetError() == nil {
		t.Error("a label that would change the search was taken")
	}
}

// What an answer means for Rampart: try again, wait, stop the connection, or give up this ticket.
func TestAnswers(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name          string
		code          int
		head          map[string]string
		body          string
		elsewhere     bool // the ticket is in a repository that was chosen
		status, after int32
		fatal         bool
		scope         string
	}{
		{"refused token", 401, nil, `{"message":"Bad credentials"}`, true, 401, 0, true, "tracker"},
		{"missing right", 403, nil, `{"message":"Resource not accessible"}`, false, 403, 0, true, ""},
		{"missing right in a chosen repository", 403, nil, `{}`, true, 403, 0, true, "ticket"},
		{"told to wait", 403, map[string]string{"Retry-After": "30"}, `{}`, true, 429, 30, false, "tracker"},
		{"the hour is used up", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": fmt.Sprint(now.Unix() + 90)}, `{}`, false, 429, 90, false, "tracker"},
		{"the hour is used up and over", 429, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": fmt.Sprint(now.Unix() - 5)}, `{}`, false, 429, 1, false, "tracker"},
		{"too fast, without a time", 403, nil, `{"message":"You have exceeded a secondary rate limit"}`, false, 429, 60, false, "tracker"},
		{"429 without a time", 429, nil, `{}`, false, 429, 60, false, "tracker"},
		{"broken", 502, nil, `<html>`, true, 502, 0, false, ""},
		{"wrong field", 422, nil, `{"message":"Validation Failed","errors":[{"field":"type","code":"invalid"}]}`, true, 422, 0, true, "ticket"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, s := newFake(t), newServer()
			s.gh.now = func() time.Time { return now }
			f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
				for k, v := range c.head {
					w.Header().Set(k, v)
				}
				w.WriteHeader(c.code)
				_, _ = w.Write([]byte(c.body))
				return true
			}
			ref := "acme/security#1"
			if c.elsewhere {
				ref = "acme/pay#1"
			}
			r, _ := s.Close(bg, &trackerv1.CloseRequest{Target: f.target(), TicketRef: ref})
			e := r.GetError()
			if e.GetHttpStatus() != c.status || e.GetRetryAfterSeconds() != c.after || e.GetFatal() != c.fatal || e.GetScope() != c.scope {
				t.Fatalf("error %v", e)
			}
			if strings.Contains(e.GetMessage(), "<html>") {
				t.Error("a page of the server is in the message")
			}
		})
	}
	t.Run("the field that is wrong is named", func(t *testing.T) {
		if got := reason([]byte(`{"message":"Validation Failed","errors":[{"field":"type","code":"invalid"},"x"]}`)); got != "Validation Failed; type invalid" {
			t.Fatal(got)
		}
	})
	t.Run("nobody answers", func(t *testing.T) {
		f, s := newFake(t), newServer()
		target := f.target()
		f.Close()
		r, _ := s.Close(bg, &trackerv1.CloseRequest{Target: target, TicketRef: "1"})
		if e := r.GetError(); e == nil || e.GetFatal() || e.GetHttpStatus() != 0 {
			t.Fatalf("error %v", e)
		}
	})
}

// A renamed repository answers 301. Followed as Go does it, the PATCH would become a GET: a success that closes nothing.
func TestAMovedIssueIsReallyClosed(t *testing.T) {
	f, s := newFake(t), newServer()
	f.repos["acme/new"] = &fakeRepo{Private: true, Issues: []map[string]any{{"number": 1, "body": "", "state": "open"}}}
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/repos/acme/old/") {
			w.Header().Set("Location", f.URL+strings.Replace(r.URL.Path, "/old/", "/new/", 1))
			w.WriteHeader(301)
			return true
		}
		return false
	}
	r, err := s.Close(bg, &trackerv1.CloseRequest{Target: f.target(), TicketRef: "acme/old#1"})
	ok(t, err, r.GetError())
	if f.repos["acme/new"].Issues[0]["state"] != "closed" {
		t.Fatal("the issue is still open")
	}
}

func TestTheTokenStaysAtGitHub(t *testing.T) {
	f, s, other := newFake(t), newServer(), newFake(t)
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Location", other.URL+r.URL.Path)
		w.WriteHeader(307)
		return true
	}
	r, _ := s.Close(bg, &trackerv1.CloseRequest{Target: f.target(), TicketRef: "1"})
	if r.GetError() == nil || other.count("") != 0 {
		t.Fatal("the token went to another address")
	}
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Location", f.URL+r.URL.Path)
		w.WriteHeader(307)
		return true
	}
	before := f.count("")
	r, _ = s.Close(bg, &trackerv1.CloseRequest{Target: f.target(), TicketRef: "1"})
	if n := f.count("") - before; r.GetError() == nil || n != maxRedirects+1 {
		t.Fatalf("%d calls in a circle", n)
	}
}

func TestSettings(t *testing.T) {
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(testKey(t))})
	for _, c := range []struct{ name, config, secrets, want string }{
		{"no repository", `{}`, `{"token":"x"}`, "repository is required"},
		{"half a name", `{"repository":"security"}`, `{"token":"x"}`, "owner/name"},
		{"a path", `{"repository":"acme/.."}`, `{"token":"x"}`, "owner/name"},
		{"the older way", `{"owner":"acme","repo":"security"}`, `{"token":"x"}`, ""},
		{"no sign-in", `{"repository":"a/b"}`, `{}`, "a token is required"},
		{"a blank token", `{"repository":"a/b"}`, `{"token":" "}`, "a token is required"},
		{"an App without its key", `{"repository":"a/b","appId":5}`, `{"token":"x"}`, "needs both"},
		{"a key without its App", `{"repository":"a/b"}`, `{"privateKey":"x"}`, "needs both"},
		{"a key that is none", `{"repository":"a/b","appId":"5"}`, `{"privateKey":"x"}`, "not a PEM"},
		{"an App", `{"repository":"a/b","appId":5}`, string(must(json.Marshal(map[string]string{"privateKey": string(pemKey)}))), ""},
		{"an id with a path", `{"repository":"a/b","appId":5,"installationId":"1/../2"}`, string(must(json.Marshal(map[string]string{"privateKey": string(pemKey)}))), "cannot be read"},
		{"not JSON", `{`, `{"token":"x"}`, "cannot be read"},
		{"http", `{"repository":"a/b","apiBaseUrl":"http://ghe.example.com/api/v3"}`, `{"token":"x"}`, "https address"},
		{"a password in the address", `{"repository":"a/b","apiBaseUrl":"https://u:p@ghe.example.com"}`, `{"token":"x"}`, "https address"},
		{"an Enterprise server", `{"repository":"a/b","apiBaseUrl":"https://ghe.example.com/api/v3/"}`, `{"token":"x"}`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var sec map[string]string
			if err := json.Unmarshal([]byte(c.secrets), &sec); err != nil {
				t.Fatal(err)
			}
			_, err := parseTarget(&trackerv1.TargetContext{ConfigJson: []byte(c.config), Secrets: sec})
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("error %v", err)
			}
		})
	}
	if !json.Valid([]byte(configSchema)) {
		t.Error("the schema of the settings is not JSON")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func rsaVerify(k *rsa.PublicKey, sum, sig []byte) error {
	return rsa.VerifyPKCS1v15(k, crypto.SHA256, sum, sig)
}

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A GitHub App signs in with its key, and its token is used until five minutes before its end.
func TestGitHubApp(t *testing.T) {
	f, s, key := newFake(t), newServer(), testKey(t)
	now := atNoon(s)
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		jwt, isJWT := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ey")
		if !isJWT {
			return false
		}
		p := strings.Split("ey"+jwt, ".")
		sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
		sig, _ := base64.RawURLEncoding.DecodeString(p[2])
		if rsaVerify(&key.PublicKey, sum[:], sig) != nil {
			w.WriteHeader(401)
			return true
		}
		var claims struct {
			Iss      string
			Iat, Exp int64
		}
		raw, _ := base64.RawURLEncoding.DecodeString(p[1])
		_ = json.Unmarshal(raw, &claims)
		if claims.Iss != "77" || claims.Exp-claims.Iat > 600 || claims.Iat > now.Unix() {
			w.WriteHeader(401)
			return true
		}
		switch r.URL.Path {
		case "/repos/acme/security/installation":
			_, _ = w.Write([]byte(`{"id":5}`))
		case "/app/installations/5/access_tokens":
			w.WriteHeader(201)
			_, _ = fmt.Fprintf(w, `{"token":"t0ken","expires_at":%q}`, now.Add(time.Hour).Format(time.RFC3339))
		case "/app":
			_, _ = w.Write([]byte(`{"slug":"acme-tickets"}`))
		default:
			w.WriteHeader(404)
		}
		return true
	}
	target := f.target("appId", "77")
	target.Secrets = map[string]string{"privateKey": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
	c, err := s.Check(bg, &trackerv1.CheckRequest{Target: target})
	ok(t, err, c.GetError())
	if c.GetAccountId() != "acme-tickets[bot]" {
		t.Errorf("account %q", c.GetAccountId())
	}
	for _, step := range []struct {
		later time.Duration
		want  int
	}{{0, 1}, {54 * time.Minute, 1}, {2 * time.Minute, 2}} {
		*now = now.Add(step.later)
		r, err := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: target, Issue: finding()})
		ok(t, err, r.GetError())
		if n := f.count("POST /app/installations"); n != step.want {
			t.Fatalf("%d tokens after %s, want %d", n, step.later, step.want)
		}
	}
	elsewhere := f.target("appId", "77", "repository", "other/repo")
	elsewhere.Secrets = target.Secrets
	c, _ = s.Check(bg, &trackerv1.CheckRequest{Target: elsewhere})
	if e := c.GetError(); e.GetScope() != "tracker" || !strings.Contains(e.GetMessage(), "not installed") {
		t.Fatalf("error %v", e)
	}
}

func TestWebhook(t *testing.T) {
	sign := func(secret, body string) string {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte(body))
		return "sha256=" + hex.EncodeToString(m.Sum(nil))
	}
	closed := `{"action":"closed","issue":{"number":7,"state_reason":"not_planned"},"repository":{"full_name":"acme/pay"},"sender":{"login":"sam"}}`
	for _, c := range []struct {
		name, event, body, secret string
		sig                       func(string) string
		verified                  bool
		action, ref, resolution   string
	}{
		{"closed", "issues", closed, "s", nil, true, "closed", "acme/pay#7", "not_planned"},
		{"reopened", "issues", strings.Replace(closed, "closed", "reopened", 1), "s", nil, true, "reopened", "acme/pay#7", "not_planned"},
		{"assigned", "issues", strings.Replace(closed, "closed", "assigned", 1), "s", nil, true, "ignored", "acme/pay#7", ""},
		{"nobody has it any more", "issues", strings.Replace(closed, "closed", "unassigned", 1), "s", nil, true, "ignored", "acme/pay#7", ""},
		{"moved", "issues", strings.Replace(closed, "closed", "transferred", 1), "s", nil, true, "ignored", "acme/pay#7", ""},
		{"deleted", "issues", strings.Replace(closed, "closed", "deleted", 1), "s", nil, true, "ignored", "acme/pay#7", ""},
		{"a label was added to a closed one", "issues", strings.Replace(strings.Replace(closed, "closed", "labeled", 1), `"number":7`, `"number":7,"state":"closed"`, 1), "s", nil, true, "ignored", "acme/pay#7", ""},
		{"an assigned pull request", "issues", strings.Replace(strings.Replace(closed, "closed", "assigned", 1), `"number":7`, `"number":7,"pull_request":{}`, 1), "s", nil, true, "ignored", "", ""},
		{"the title of an issue", "issues", strings.Replace(closed, "closed", "edited", 1), "s", nil, true, "ignored", "", ""},
		{"a label was added", "issues", strings.Replace(closed, "closed", "labeled", 1), "s", nil, true, "ignored", "", ""},
		{"a comment", "issue_comment", strings.Replace(closed, "closed", "created", 1), "s", nil, true, "commented", "acme/pay#7", ""},
		{"a pull request", "issues", strings.Replace(closed, `"number":7`, `"number":7,"pull_request":{}`, 1), "s", nil, true, "ignored", "", ""},
		{"ping", "ping", `{"zen":"x"}`, "s", nil, true, "ignored", "", ""},
		{"not JSON", "issues", `x`, "s", nil, true, "ignored", "", ""},
		{"no secret in Rampart", "issues", closed, "", nil, false, "", "", ""},
		{"another secret", "issues", closed, "s", func(b string) string { return sign("other", b) }, false, "", "", ""},
		{"no signature", "issues", closed, "s", func(string) string { return "" }, false, "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, form := range []bool{false, true} {
				body, kind := c.body, "application/json"
				if form {
					body, kind = "payload="+url.QueryEscape(c.body), "application/x-www-form-urlencoded"
				}
				sig := sign(c.secret, body)
				if c.sig != nil {
					sig = c.sig(body)
				}
				r, err := newServer().ParseWebhook(bg, &trackerv1.ParseWebhookRequest{Body: []byte(body), WebhookSecret: c.secret,
					Headers: map[string]string{"x-hub-signature-256": sig, "x-github-event": c.event, "x-github-delivery": "d1", "content-type": kind}})
				if err != nil || r.GetVerified() != c.verified || r.GetEventAction() != c.action || r.GetExternalRef() != c.ref || r.GetResolution() != c.resolution || r.GetTargetState() != "" {
					t.Fatalf("form %v: %v %v", form, r, err)
				}
				if c.verified && r.GetDeliveryId() != "d1" || !c.verified && r.GetRejectReason() == "" {
					t.Fatalf("form %v: %v", form, r)
				}
			}
		})
	}
}

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"thanks @octocat":       "thanks @\u200boctocat",
		"@a and (@b)":           "@\u200ba and (@\u200bb)",
		"npm/%40x/y@1.2.3":      "npm/%40x/y@1.2.3", // a version is not a name
		"robin@example.com":     "robin@example.com",
		"import @types/node, @": "import @\u200btypes/node, @",
	} {
		if got := quiet(in); got != want {
			t.Errorf("%q became %q", in, got)
		}
	}
	iss := finding()
	iss.Description = strings.Repeat("ab", 50000)
	body := text(iss, "")
	if n := len([]rune(body)); n > 65536 || !marked(body, label) {
		t.Fatalf("%d characters, found again: %v", n, marked(body, label))
	}
	iss = finding()
	iss.LocationPath = "a\n\n---\n`rampart-f-other`"
	if strings.Contains(text(iss, ""), "\n`rampart-f-other`") {
		t.Error("a path can write lines of its own")
	}
}

func TestPollStopsAtTheConnection(t *testing.T) {
	f, s := newFake(t), newServer()
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Retry-After", "9")
		w.WriteHeader(429)
		return true
	}
	refs := []string{}
	for n := 1; n <= 200; n++ {
		refs = append(refs, fmt.Sprint(n))
	}
	r, err := s.PollStates(bg, &trackerv1.PollStatesRequest{Target: f.target(), TicketRefs: refs})
	if err != nil || r.GetError().GetRetryAfterSeconds() != 9 || len(r.GetStates()) != 0 {
		t.Fatalf("%v %v", r, err)
	}
	if n := f.count(""); n > 3*pollAtOnce {
		t.Fatalf("%d calls after GitHub asked to wait", n)
	}
}
