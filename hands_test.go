package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

// withIssues is a GitHub with an issue in each of three repositories, of which the connection uses the first two.
func withIssues(t *testing.T) *fake {
	f := newFake(t)
	issue := func(repo string) map[string]any {
		return map[string]any{"number": 1, "title": "Old work", "body": "", "state": "open", "labels": []any{}, "assignees": []any{}, "html_url": "https://github.com/" + repo + "/issues/1", "repository_url": f.URL + "/repos/" + repo}
	}
	f.repos["acme/payments"] = &fakeRepo{Private: true, People: []string{"sam"}}
	f.repos["acme/secret"] = &fakeRepo{Private: true}
	for name, r := range f.repos {
		r.Issues = append(r.Issues, issue(name))
	}
	return f
}

func TestFindingATicketThatSomebodyOpened(t *testing.T) {
	f, s := withIssues(t), newServer()
	u, _ := url.Parse(f.URL)
	for text, want := range map[string]string{
		"1": "acme/security#1", " #1 ": "acme/security#1", "acme/security#1": "acme/security#1", "ACME/Security#1": "acme/security#1", "payments#1": "acme/payments#1",
		f.URL + "/acme/security/issues/1":                                "acme/security#1",
		f.URL + "/acme/payments/issues/1?notification=1#issuecomment-99": "acme/payments#1",
		u.Host + "/acme/security/issues/1":                               "acme/security#1",
	} {
		if strings.Contains(text, "ACME") {
			f.repos["ACME/Security"] = f.repos["acme/security"] // GitHub does not look at the letters
		}
		res, err := s.FindTicket(bg, &trackerv1.FindTicketRequest{Target: f.target(), Text: text, Places: []string{"payments"}})
		delete(f.repos, "ACME/Security")
		ok(t, err, res.GetError())
		if !res.GetFound() || !strings.EqualFold(res.GetTicketId(), want) || res.GetTitle() != "Old work" || !strings.HasPrefix(res.GetTicketUrl(), "https://github.com/acme/") {
			t.Errorf("%q: %v", text, res)
		}
	}
}

func TestTicketsThatAreNotFound(t *testing.T) {
	f, s := withIssues(t), newServer()
	f.repos["acme/security"].Issues = append(f.repos["acme/security"].Issues,
		map[string]any{"number": 2, "title": "A change", "pull_request": map[string]any{}, "repository_url": f.URL + "/repos/acme/security"},
		map[string]any{"number": 7, "title": "Moved", "html_url": "https://github.com/acme/secret/issues/7", "repository_url": f.URL + "/repos/acme/secret"},
		map[string]any{"number": 8, "title": "Moved", "html_url": "https://github.com/acme/payments/issues/8", "repository_url": f.URL + "/repos/acme/payments"})
	find := func(text string) *trackerv1.FindTicketResponse {
		t.Helper()
		res, err := s.FindTicket(bg, &trackerv1.FindTicketRequest{Target: f.target(), Text: text, Places: []string{"payments"}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for text, why := range map[string]string{
		"99": "", "#2": "pull request", "#3": "moved to acme/secret",
		"acme/secret#1": "acme/secret is not a repository of this connection", f.URL + "/acme/secret/issues/1": "not a repository of this connection",
		"https://github.example.com/acme/security/issues/1": "not an address of", f.URL + "/acme/security/pull/1": "not the address of an issue", f.URL + "/acme/security": "not the address of an issue", f.URL: "not the address of an issue",
		"": "Write the number", "SEC-7": "Write the number", "0": "Write the number", "-1": "Write the number", "a/b/c#1": "Write the number", "../x#1": "Write the number", "#": "Write the number",
	} {
		before := f.count("GET /repos/acme/secret")
		res := find(text)
		if res.GetFound() || res.GetError() != nil || !strings.Contains(res.GetReason(), why) || why == "" && res.GetReason() != "" {
			t.Errorf("%q: %v, expected %q", text, res, why)
		}
		if f.count("GET /repos/acme/secret") != before {
			t.Errorf("%q: another repository was read", text)
		}
	}
	if res := find("#4"); !res.GetFound() || res.GetTicketId() != "acme/payments#8" {
		t.Errorf("moved to a repository that is used: %v", res)
	}

	// The vulnerabilities are not named where everybody reads them.
	f.repos["acme/security"].Private = false
	if res := find("#1"); res.GetFound() || !strings.Contains(res.GetReason(), "is public") {
		t.Errorf("a public repository: %v", res)
	}
	if res, _ := s.FindTicket(bg, &trackerv1.FindTicketRequest{Target: f.target("allowPublic", "true"), Text: "#1"}); !res.GetFound() {
		t.Errorf("a public one on purpose: %v", res)
	}
	for code, scope := range map[int]string{401: "tracker", 500: ""} {
		f.answer = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(code); return true }
		if res := find("#1"); res.GetFound() || res.GetError() == nil || res.GetError().GetScope() != scope {
			t.Errorf("%d: %v", code, res)
		}
	}
	if res, err := s.FindTicket(bg, &trackerv1.FindTicketRequest{Text: "#1"}); err != nil || res.GetError() == nil {
		t.Errorf("without settings: %v %v", res, err)
	}
}

func TestTheAddressOfThePages(t *testing.T) {
	for api, want := range map[string]string{"https://api.github.com": "github.com", "https://api.acme.ghe.com": "acme.ghe.com", "https://github.example.com/api/v3": "github.example.com"} {
		if got := (&target{api: api}).web(); got != want {
			t.Errorf("%s: %s", api, got)
		}
	}
	if repo, n, why := (&target{api: "https://api.github.com", repo: "acme/x"}).pasted("https://www.GitHub.com/acme/x/issues/12"); repo != "acme/x" || n != 12 || why != "" {
		t.Error(repo, n, why)
	}
}

func TestGivingATicketToSomebody(t *testing.T) {
	f, s := withIssues(t), newServer()
	f.emails["robin@example.com"], f.emails["sam@example.com"], f.emails["zoe@example.com"] = "robin", "sam", "zoe"
	give := func(ref, email, account string) *trackerv1.AssignResponse {
		t.Helper()
		res, err := s.Assign(bg, &trackerv1.AssignRequest{Target: f.target(), TicketRef: ref, Email: email, Account: account})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	has := func() string {
		out := []string{}
		for _, a := range f.repos["acme/security"].Issues[0]["assignees"].([]any) {
			out = append(out, a.(map[string]any)["login"].(string))
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct{ email, account, want, why string }{
		{"robin@example.com", "", "robin", ""},
		{"robin@example.com", "sam", "sam", ""}, // what was chosen on the screen counts first
		{"nobody@example.com", "", "sam", "No account was found for nobody@example.com."},
		{"zoe@example.com", "", "sam", "zoe cannot be assigned in acme/security."},
		{"", "", "", ""},
		{"", "robin", "robin", ""},
	} {
		res := give("acme/security#1", c.email, c.account)
		if res.GetError() != nil || res.GetAssigned() != (c.why == "") || res.GetReason() != c.why || c.why == "" && res.GetAssigneeName() != c.want || has() != c.want {
			t.Errorf("%q %q: %v, and %q has it", c.email, c.account, res, has())
		}
	}
	f.repos["acme/security"].People = append(f.repos["acme/security"].People, "zoe") // somebody gives zoe the right, and it is tried again
	if res := give("acme/security#1", "zoe@example.com", ""); !res.GetAssigned() || has() != "zoe" {
		t.Errorf("what was asked a moment ago is not asked again: %v", res)
	}
	if res := give("acme/security#99", "robin@example.com", ""); res.GetError().GetHttpStatus() != 404 || res.GetError().GetScope() != "ticket" {
		t.Errorf("a ticket that is not there: %v", res)
	}
	if res := give("nonsense", "robin@example.com", ""); res.GetError().GetScope() != "ticket" {
		t.Errorf("no ticket: %v", res)
	}
	// GitHub answers 200 to an account that may not push, and leaves the people as they were.
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPatch {
			_, _ = w.Write([]byte(`{"number":1,"assignees":[{"login":"robin"}]}`))
		}
		return r.Method == http.MethodPatch
	}
	if res := give("acme/security#1", "sam@example.com", ""); res.GetAssigned() || !strings.Contains(res.GetReason(), "right to push") {
		t.Errorf("nothing was changed: %v", res)
	}
	if res := give("acme/security#1", "", ""); res.GetAssigned() {
		t.Errorf("robin still has it: %v", res)
	}
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(500); return true }
	if res := give("acme/security#1", "robin@example.com", ""); res.GetAssigned() || res.GetError() == nil {
		t.Errorf("GitHub is down: %v", res)
	}
}
