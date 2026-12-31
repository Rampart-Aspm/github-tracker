package main

import (
	"net/http"
	"strings"
	"testing"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

func TestReason(t *testing.T) {
	with := func(why string, labels ...string) issue {
		i := issue{State: "closed", StateReason: why}
		for _, l := range labels {
			i.Labels = append(i.Labels, struct {
				Name string `json:"name"`
			}{l})
		}
		return i
	}
	own := &target{reasons: map[string]string{"accepted": wontDo, "wontfix": other}}
	for _, c := range []struct {
		t    *target
		i    issue
		want string
	}{
		{&target{}, with("completed"), fixed}, {&target{}, with("not_planned"), wontDo}, {&target{}, with("duplicate"), duplicate}, {&target{}, with(""), other}, {&target{}, with("something new"), other},
		{&target{}, with("completed", "rampart", "bug"), fixed},
		{&target{}, with("completed", "False-Positive"), falsePositive}, // people close with the button, and say why with a label
		{&target{}, with("not_planned", "false_positive"), falsePositive}, {&target{}, with("not_planned", "not affected"), notAffected},
		{&target{}, with("completed", "wontfix"), wontDo}, {&target{}, with("not_planned", "duplicate"), duplicate},
		{&target{}, with("not_planned", "wontfix", "false positive"), falsePositive},
		{own, with("completed", "Accepted"), wontDo}, {own, with("not_planned", "wontfix"), other}, {own, with("completed", "false positive"), falsePositive}, {own, with("completed"), fixed},
	} {
		if got := c.t.reason(c.i); got != c.want {
			t.Errorf("%+v: %s, expected %s", c.i, got, c.want)
		}
	}
}

func TestCloseReasonsAreRead(t *testing.T) {
	f := newFake(t)
	tc := f.target()
	tc.ConfigJson = []byte(strings.Replace(string(tc.ConfigJson), "{", `{"closeReasons":{"Risk-OK":"wont_do"},`, 1))
	tg, err := parseTarget(tc)
	if err != nil || tg.reasons["risk ok"] != wontDo {
		t.Fatal(tg, err)
	}
	tc.ConfigJson = []byte(strings.Replace(string(tc.ConfigJson), "wont_do", "nonsense", 1))
	if _, err := parseTarget(tc); err == nil || !strings.Contains(err.Error(), "Risk-OK") || !strings.Contains(err.Error(), "false_positive") {
		t.Fatal(err)
	}
}

func TestPollSaysWhatPeopleDid(t *testing.T) {
	f, s := newFake(t), newServer()
	f.repos["acme/pay"] = &fakeRepo{Private: true}
	add := func(repo string, more map[string]any) {
		r := f.repos[repo]
		i := map[string]any{"id": 1000 + len(r.Issues), "number": len(r.Issues) + 1, "body": "", "state": "open", "repository_url": f.URL + "/repos/" + repo, "html_url": "https://github.com/" + repo}
		for k, v := range more {
			i[k] = v
		}
		r.Issues = append(r.Issues, i)
	}
	add("acme/security", map[string]any{"assignees": named([]any{"robin", "sam"}, "login")})
	add("acme/security", map[string]any{"state": "closed", "state_reason": "not_planned", "closed_by": map[string]string{"login": "sam"}, "updated_at": "2026-12-30T10:00:00Z", "repository_url": f.URL + "/repos/Acme/Security"}) // the same name to GitHub
	add("acme/security", nil)                                                                                                                                                                                                      // moved to acme/pay#1
	add("acme/pay", map[string]any{"state": "closed", "state_reason": "completed", "closed_by": map[string]string{"login": "robin"}})
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/repos/acme/security/issues/3" {
			w.Header().Set("Location", f.URL+"/repos/acme/pay/issues/1")
			w.WriteHeader(301)
			return true
		}
		return false
	}
	p, err := s.PollStates(bg, &trackerv1.PollStatesRequest{Target: f.target(), TicketRefs: []string{"acme/security#1", "acme/security#2", "acme/security#3", "acme/security#4"}})
	ok(t, err, p.GetError())
	x := p.GetStates()
	if len(x) != 4 {
		t.Fatal(x)
	}
	for n, want := range []struct{ status, category, reason, assignee, by, id, ref, url string }{
		{"open", "todo", "", "robin, sam", "", "1000", "", "https://github.com/acme/security"},
		{"not planned", "done", wontDo, "", "sam", "1001", "", "https://github.com/acme/security"},
		{"completed", "done", fixed, "", "robin", "1000", "acme/pay#1", "https://github.com/acme/pay"},
	} {
		if g := x[n]; g.GetExternalStatus() != want.status || g.GetCategory() != want.category || g.GetReason() != want.reason || g.GetAssigneeName() != want.assignee || g.GetClosedByName() != want.by || g.GetPlatformId() != want.id ||
			g.GetCurrentRef() != want.ref || g.GetTicketUrl() != want.url || g.GetMissing() {
			t.Errorf("%d: %v", n, g)
		}
	}
	if g := x[3]; !g.GetMissing() || g.GetClosed() || g.GetCategory() != "" {
		t.Errorf("gone: %v", g)
	}
}
