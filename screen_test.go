package main

import (
	"net/http"
	"strings"
	"testing"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

func TestDescribe(t *testing.T) {
	f, s := newFake(t), newServer()
	target := f.target("apiBaseUrl", "https://ghe.example.com/api/v3")
	r, err := s.Describe(bg, &trackerv1.DescribeRequest{Target: target})
	ok(t, err, r.GetError())
	if r.GetPlace() != "ghe.example.com, repository acme/security" || !r.GetPreview() || len(r.GetPages()) != 4 {
		t.Fatalf("%v", r)
	}
	kinds := map[string]bool{}
	for _, m := range r.GetMappings() {
		kinds[m.GetKind()] = m.GetAutomatic()
	}
	if len(kinds) != 4 || !kinds["person"] || kinds["team"] || kinds["application"] || kinds["severity"] {
		t.Fatalf("mappings %v", kinds)
	}
	if f.count("") != 0 {
		t.Error("the screen is described without asking GitHub")
	}
}

func lookup(t *testing.T, s *server, f *fake, kind, search, value string, limit int32) ([]*trackerv1.LookupItem, bool) {
	t.Helper()
	r, err := s.Lookup(bg, &trackerv1.LookupRequest{Target: f.target(), Kind: kind, Search: search, ForValue: value, Limit: limit})
	ok(t, err, r.GetError())
	return r.GetItems(), r.GetMore()
}

func ids(items []*trackerv1.LookupItem) string {
	var out []string
	for _, i := range items {
		id := i.GetId()
		if i.GetExact() {
			id += "!"
		}
		out = append(out, id)
	}
	return strings.Join(out, " ")
}

// An account is certain when GitHub links its commit to the address, or when its profile shows the address. Nothing else is.
func TestWhoAnAddressIs(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(f *fake)
		want  string
	}{
		{"wrote commits", func(f *fake) { f.emails["robin@example.com"] = "robin" }, "robin! sam"},
		{"on the profile", func(f *fake) { f.profile["sam"] = "robin@example.com" }, "sam! robin"},
		{"nobody", func(*fake) {}, "robin sam"}, // the login that looks like the address proves nothing
		{"a bot", func(f *fake) { f.emails["robin@example.com"] = "helper[bot]" }, "robin sam"},
		{"two profiles", func(f *fake) { f.profile["sam"], f.profile["lee"] = "robin@example.com", "robin@example.com" }, "robin sam"},
		{"an empty repository", func(f *fake) {
			f.answer = func(w http.ResponseWriter, r *http.Request) bool {
				if strings.HasSuffix(r.URL.Path, "/commits") {
					w.WriteHeader(409)
				}
				return strings.HasSuffix(r.URL.Path, "/commits")
			}
			f.profile["sam"] = "robin@example.com"
		}, "sam! robin"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, s := newFake(t), newServer()
			c.setup(f)
			if got, _ := lookup(t, s, f, "person", "", "robin@example.com", 0); ids(got) != c.want {
				t.Fatalf("got %s", ids(got))
			}
		})
	}
	f, s := newFake(t), newServer()
	if got, _ := lookup(t, s, f, "person", "SA", "", 0); ids(got) != "sam" {
		t.Fatalf("searched: %s", ids(got))
	}
	f.emails["lee@example.com"] = "lee"
	if got, _ := lookup(t, s, f, "person", "lee@example.com", "robin@example.com", 0); ids(got) != "lee! robin sam" {
		t.Fatalf("an address was typed: %s", ids(got))
	}
}

func TestLookupLists(t *testing.T) {
	f, s := newFake(t), newServer()
	f.repos["acme/shop"], f.repos["acme/open"], f.repos["acme/old"], f.repos["other/shop"] = &fakeRepo{Private: true}, &fakeRepo{}, &fakeRepo{Private: true, Archived: true}, &fakeRepo{Private: true}
	if got, more := lookup(t, s, f, "application", "", "Shop", 0); ids(got) != "acme/shop! acme/security other/shop" || more {
		t.Errorf("repositories: %s", ids(got))
	}
	if got, more := lookup(t, s, f, "team", "", "", 1); ids(got) != "acme/security" || !more {
		t.Errorf("one of them: %s %v", ids(got), more)
	}
	if got, _ := lookup(t, s, f, "severity", "", "high", 0); ids(got) != "severity: high! bug" {
		t.Errorf("labels: %s", ids(got))
	}
	r, _ := s.Lookup(bg, &trackerv1.LookupRequest{Target: f.target(), Kind: "planet"})
	if r.GetError() == nil {
		t.Error("an unknown kind was answered")
	}
	f.answer = func(w http.ResponseWriter, r *http.Request) bool { // a token that may not list
		if strings.HasPrefix(r.URL.Path, "/user/repos") || strings.HasPrefix(r.URL.Path, "/installation/") {
			w.WriteHeader(403)
			return true
		}
		return false
	}
	if got, _ := lookup(t, newServer(), f, "team", "", "", 0); ids(got) != "acme/security" {
		t.Errorf("without a list: %s", ids(got))
	}
}

// A list is kept for a minute, and never for another token.
func TestWhatIsKept(t *testing.T) {
	f, s := newFake(t), newServer()
	now := atNoon(s)
	lookup(t, s, f, "severity", "", "", 0)
	lookup(t, s, f, "severity", "bu", "", 0)
	if n := f.count("GET /repos/acme/security/labels"); n != 1 {
		t.Fatalf("%d calls", n)
	}
	other := f.target()
	other.Secrets["credentials"] = "stranger"
	r, _ := s.Lookup(bg, &trackerv1.LookupRequest{Target: other, Kind: "severity"})
	if r.GetError().GetHttpStatus() != 401 {
		t.Fatal("another token was given the kept list")
	}
	*now = now.Add(keepAnswers)
	lookup(t, s, f, "severity", "", "", 0)
	if n := f.count("GET /repos/acme/security/labels"); n != 3 {
		t.Fatalf("%d calls", n)
	}
}

func TestPreviewIsWhatIsSent(t *testing.T) {
	f, s := newFake(t), newServer()
	iss := finding()
	iss.Mapped = map[string]string{"severity": "severity: high", "person": "sam"}
	iss.CustomFields = []*trackerv1.CustomFieldValue{{Name: "type", Kind: "string", StringValue: "Bug"}, {Name: "milestone", Kind: "number", NumberValue: 3}, {Name: "colour", Kind: "string", StringValue: "red"}}
	p, err := s.Preview(bg, &trackerv1.PreviewRequest{Target: f.target(), Issue: iss})
	ok(t, err, p.GetError())
	if f.count("POST") != 0 {
		t.Fatal("a preview opened something")
	}
	got := map[string]string{}
	for _, x := range p.GetFields() {
		got[x.GetName()] = x.GetValue()
	}
	if got["Repository"] != "acme/security" || got["Labels"] != "rampart, severity: high" || got["Assignee"] != "sam" || got["Type"] != "Bug" || got["Milestone"] != "3" {
		t.Errorf("fields %v", got)
	}
	if n := p.GetNotes(); len(n) != 1 || !strings.Contains(n[0], "colour") {
		t.Errorf("notes %v", n)
	}
	r, err := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target(), Issue: iss})
	ok(t, err, r.GetError())
	sent := f.lastBody()
	if sent["title"] != p.GetTitle() || sent["body"] != p.GetBody() || sent["type"] != "Bug" || sent["milestone"] != 3.0 || len(sent["assignees"].([]any)) != 1 {
		t.Errorf("sent %v", sent)
	}
}

func TestTypeAndMilestoneOfTheConnection(t *testing.T) {
	f, s := newFake(t), newServer()
	r, err := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target("type", "Task", "milestone", "4"), Issue: finding()})
	ok(t, err, r.GetError())
	if b := f.lastBody(); b["type"] != "Task" || b["milestone"] != 4.0 {
		t.Fatalf("sent %v", b)
	}
	r, err = s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target(), Issue: finding()})
	ok(t, err, r.GetError())
	b := f.lastBody()
	_, hasType := b["type"]
	if _, hasMilestone := b["milestone"]; hasType || hasMilestone {
		t.Fatalf("sent %v", b)
	}
}

func TestWhyNobodyIsAssigned(t *testing.T) {
	for _, c := range []struct {
		name, owner string
		mapped      map[string]string
		want        string
		named       bool // the text names the owner
	}{
		{"no owner", "", nil, "Nobody in Rampart owns", false},
		{"no account", "lee@example.com", nil, "No account was found", true},
		{"chosen nobody", "robin@example.com", map[string]string{"person": ""}, "Nobody was chosen", true},
		{"may not have it", "robin@example.com", map[string]string{"person": "stranger"}, "cannot be assigned", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, s := newFake(t), newServer()
			f.emails["robin@example.com"] = "robin"
			iss := finding()
			iss.OwnerEmail, iss.Mapped = c.owner, c.mapped
			p, err := s.Preview(bg, &trackerv1.PreviewRequest{Target: f.target(), Issue: iss})
			ok(t, err, p.GetError())
			if n := p.GetNotes(); len(n) != 1 || !strings.Contains(n[0], c.want) {
				t.Errorf("notes %v", n)
			}
			if got := strings.Contains(p.GetBody(), "Owner in Rampart"); got != c.named {
				t.Errorf("the text names the owner: %v", got)
			}
			r, err := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target(), Issue: iss})
			ok(t, err, r.GetError())
			if _, has := f.lastBody()["assignees"]; has {
				t.Error("somebody was sent")
			}
		})
	}
	// Known by commits in the repository of the connection, for a ticket in another one.
	f, s := newFake(t), newServer()
	f.repos["acme/pay"] = &fakeRepo{Private: true, People: []string{"robin"}}
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/repos/acme/pay/commits" {
			_, _ = w.Write([]byte("[]"))
			return true
		}
		return false
	}
	f.emails["robin@example.com"] = "robin"
	iss := finding()
	iss.Mapped = map[string]string{"team": "acme/pay"}
	r, err := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target(), Issue: iss})
	ok(t, err, r.GetError())
	if a, _ := f.lastBody()["assignees"].([]any); len(a) != 1 || a[0] != "robin" {
		t.Errorf("assignees %v", a)
	}
	// A limit is a reason to wait, and not to open a ticket without its person.
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/commits") {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(403)
			return true
		}
		return false
	}
	before := f.count("POST")
	r, _ = newServer().CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target(), Issue: finding()})
	if r.GetError().GetRetryAfterSeconds() != 5 || f.count("POST") != before {
		t.Fatalf("%v", r)
	}
}
