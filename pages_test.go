package main

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

func show(t *testing.T, s *server, f *fake, page string, places ...string) *trackerv1.ShowResponse {
	t.Helper()
	r, err := s.Show(bg, &trackerv1.ShowRequest{Target: f.target(), Page: page, Places: places})
	ok(t, err, r.GetError())
	// What Rampart draws: as many cells as columns, names it takes, and only actions that are there.
	id, known := regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`), map[string]bool{}
	for _, a := range r.GetActions() {
		if known[a.GetId()] = true; !id.MatchString(a.GetId()) {
			t.Errorf("action %q", a.GetId())
		}
		for _, x := range a.GetFields() {
			if !id.MatchString(x.GetName()) || x.GetKind() == "lookup" && !id.MatchString(x.GetLookupKind()) {
				t.Errorf("field %v", x)
			}
		}
	}
	for _, b := range r.GetBlocks() {
		for _, row := range b.GetTable().GetRows() {
			if len(row.GetCells()) != len(b.GetTable().GetColumns()) {
				t.Errorf("row %s has %d cells", row.GetId(), len(row.GetCells()))
			}
			for _, a := range row.GetActions() {
				if !known[a] {
					t.Errorf("row %s names the action %s", row.GetId(), a)
				}
			}
		}
	}
	return r
}

func rows(r *trackerv1.ShowResponse) []string {
	var out []string
	for _, row := range r.GetBlocks()[0].GetTable().GetRows() {
		var c []string
		for _, x := range row.GetCells() {
			c = append(c, x.GetText())
		}
		out = append(out, strings.Join(c, "|")+" ["+strings.Join(row.GetActions(), " ")+"]")
	}
	return out
}

func press(t *testing.T, s *server, f *fake, page, action, row string, v map[string]string, places ...string) *trackerv1.ActResponse {
	t.Helper()
	r, err := s.Act(bg, &trackerv1.ActRequest{Target: f.target(), Page: page, Action: action, Row: row, Values: v, Places: places})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRepositoriesPage(t *testing.T) {
	f, s := newFake(t), newServer()
	f.repos["acme/open"] = &fakeRepo{}
	got := rows(show(t, s, f, "repositories", "acme/open", "acme/typo", "acme/security", "bad name"))
	if len(got) != 3 || !strings.HasPrefix(got[0], "acme/security|Can be opened|Members") || !strings.Contains(got[1], "is public") || !strings.Contains(got[1], "|Everybody") || !strings.Contains(got[2], "no such repository") {
		t.Fatalf("%q", got)
	}
}

func TestIssuesPage(t *testing.T) {
	f, s := newFake(t), newServer()
	f.repos["acme/security"].Labels = append(f.repos["acme/security"].Labels, "later")
	made, err := s.CreateIssue(bg, &trackerv1.CreateIssueRequest{Target: f.target(), Issue: finding()})
	ok(t, err, made.GetError())
	opened := press(t, s, f, "issues", "open", "", map[string]string{"repository": "acme/security", "title": "Renew the certificate", "text": "ask @sam", "person": "sam"})
	ok(t, nil, opened.GetError())
	if opened.GetLink() != "https://github.com/acme/security/issues/2" || f.repos["acme/security"].Issues[1]["body"] != "ask @sam" { // a person wrote it, and means it
		t.Fatalf("%v", opened)
	}
	f.repos["acme/security"].Issues = append(f.repos["acme/security"].Issues, map[string]any{"number": 3, "title": "not ours", "body": "", "state": "open", "labels": []any{}, "created_at": "2026-12-02T00:00:00Z"})

	got := rows(show(t, s, f, "issues"))
	if len(got) != 2 || !strings.HasPrefix(got[0], "acme/security#2|Renew the certificate|sam||2026-12-01 10:02 UTC [comment assign label close]") || !strings.HasPrefix(got[1], "acme/security#1|") || !strings.HasSuffix(got[1], "[comment assign label]") {
		t.Fatalf("%q", got)
	}

	for _, c := range []struct {
		name, action, row string
		v                 map[string]string
		want              string // of the refusal. Empty: it is done
	}{
		{"comment", "comment", "acme/security#1", map[string]string{"text": "hello"}, ""},
		{"an empty comment", "comment", "acme/security#1", map[string]string{"text": " \n"}, "needs a text"},
		{"assign", "assign", "acme/security#1", map[string]string{"person": "sam"}, ""},
		{"assign a stranger", "assign", "acme/security#1", map[string]string{"person": "stranger"}, "cannot be assigned"},
		{"label", "label", "acme/security#1", map[string]string{"label": "later"}, ""},
		{"no label", "label", "acme/security#1", nil, "choose a label"},
		{"close the ticket of a finding", "close", "acme/security#1", map[string]string{"reason": "completed"}, "ticket of a finding"},
		{"close without a reason", "close", "acme/security#2", nil, "choose why"},
		{"close", "close", "acme/security#2", map[string]string{"reason": "not_planned"}, ""},
		{"an issue of somebody else", "comment", "acme/security#3", map[string]string{"text": "x"}, "did not come from Rampart"},
		{"a repository that is not used", "comment", "acme/other#1", map[string]string{"text": "x"}, "not of a repository"},
		{"a path", "comment", "acme/security#1/../2", map[string]string{"text": "x"}, "not of a repository"},
		{"no row", "comment", "", nil, "not of a repository"},
		{"an unknown action", "burn", "acme/security#1", nil, "no action"},
		{"open in a repository that is not used", "open", "", map[string]string{"repository": "acme/other", "title": "x"}, "repositories that are used"},
		{"open without a title", "open", "", map[string]string{"repository": "acme/security", "title": " "}, "needs a title"},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := f.count("POST") + f.count("PATCH")
			r := press(t, s, f, "issues", c.action, c.row, c.v)
			if c.want == "" {
				ok(t, nil, r.GetError())
				if r.GetMessage() == "" {
					t.Error("nothing is said")
				}
				return
			}
			if !strings.Contains(r.GetError().GetMessage(), c.want) || f.count("POST")+f.count("PATCH") != before {
				t.Fatalf("%v", r)
			}
		})
	}
	i := f.repos["acme/security"].Issues
	if a := i[0]["assignees"].([]any); len(a) != 1 || a[0].(map[string]any)["login"] != "sam" || !labelled(i[0], "later") || i[0]["state"] != "open" || i[1]["state"] != "closed" || i[1]["state_reason"] != "not_planned" || f.repos["acme/security"].Comments[1][0] != "hello" {
		t.Fatalf("%v", i[:2])
	}
	ok(t, nil, press(t, s, f, "issues", "assign", "acme/security#1", nil).GetError())
	if a := i[0]["assignees"].([]any); len(a) != 0 {
		t.Errorf("still assigned: %v", a)
	}
	f.repos["acme/open"] = &fakeRepo{}
	if r := press(t, s, f, "issues", "open", "", map[string]string{"repository": "acme/open", "title": "x"}, "acme/open"); !strings.Contains(r.GetError().GetMessage(), "is public") {
		t.Errorf("%v", r)
	}
}

func TestRunsPage(t *testing.T) {
	f, s := newFake(t), newServer()
	run := func(id int, status, conclusion string, attempt int) map[string]any {
		return map[string]any{"id": id, "name": "CI", "display_title": "a change", "run_number": id, "run_attempt": attempt, "head_branch": "main", "event": "push", "status": status, "conclusion": conclusion,
			"html_url": "https://github.com/x", "created_at": "2026-12-01T10:0" + string(rune('0'+id)) + ":00Z", "triggering_actor": map[string]string{"login": "sam"}}
	}
	f.runs = []map[string]any{run(1, "completed", "success", 1), run(2, "completed", "failure", 2), run(3, "in_progress", "", 1), run(4, "completed", "brand_new", 1)}
	want := []string{
		"CI #4|a change|brand_new|acme/security|main|sam (push)|2026-12-01 10:04 UTC [rerun]",
		"CI #3|a change|Running|acme/security|main|sam (push)|2026-12-01 10:03 UTC [cancel]",
		"CI #2, try 2|a change|Failed|acme/security|main|sam (push)|2026-12-01 10:02 UTC [rerun-failed rerun]",
		"CI #1|a change|Passed|acme/security|main|sam (push)|2026-12-01 10:01 UTC [rerun]",
	}
	if got := rows(show(t, s, f, "runs", "acme/gone")); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s", strings.Join(got, "\n"))
	}
	if text := show(t, s, f, "runs", "acme/gone").GetBlocks()[0].GetText(); !strings.Contains(text, "acme/gone") {
		t.Errorf("a repository that cannot be read is not named: %q", text)
	}
	for action, call := range map[string]string{"rerun": "rerun", "rerun-failed": "rerun-failed-jobs", "cancel": "cancel"} {
		ok(t, nil, press(t, s, f, "runs", action, "acme/security#12", nil).GetError())
		if f.count("POST /repos/acme/security/actions/runs/12/"+call) == 0 {
			t.Errorf("%s was not asked for", call)
		}
	}
	for _, r := range []*trackerv1.ActResponse{press(t, s, f, "runs", "delete", "acme/security#12", nil), press(t, s, f, "runs", "rerun", "other/repo#12", nil), press(t, s, f, "runs", "rerun", "acme/security#-1", nil), press(t, s, f, "moon", "rerun", "acme/security#1", nil)} {
		if r.GetError() == nil {
			t.Errorf("taken: %v", r)
		}
	}
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"message":"Unable to retry this workflow run because it was created over a month ago"}`))
		return true
	}
	if r := press(t, s, f, "runs", "rerun", "acme/security#12", nil); !strings.Contains(r.GetError().GetMessage(), "over a month ago") {
		t.Errorf("the reason is not told: %v", r)
	}
}

func TestWorkflowsPage(t *testing.T) {
	f, s := newFake(t), newServer()
	flow := func(id int, path, state string) map[string]any {
		return map[string]any{"id": id, "name": "w", "path": path, "state": state, "html_url": "https://github.com/x"}
	}
	f.flows = []map[string]any{flow(1, ".github/workflows/ci.yml", "active"), flow(2, ".github/workflows/old.yml", "disabled_manually"), flow(3, "dynamic/dependabot", "active"), flow(4, ".github/workflows/x.yml", "deleted"), flow(5, ".github/workflows/y.yml", "disabled_inactivity")}
	got := rows(show(t, s, f, "workflows"))
	if len(got) != 4 || !strings.HasSuffix(got[0], "On [start disable]") || !strings.HasSuffix(got[1], "Off [enable]") || !strings.HasSuffix(got[2], "On []") || !strings.Contains(got[3], "60 days [enable]") {
		t.Fatalf("%q", got)
	}
	ok(t, nil, press(t, s, f, "workflows", "start", "acme/security#1", map[string]string{"inputs": "level = high\n\nurl=https://a/?b=c\n"}).GetError())
	sent := f.lastBody()
	if in := sent["inputs"].(map[string]any); sent["ref"] != "trunk" || len(in) != 2 || in["level"] != "high" || in["url"] != "https://a/?b=c" {
		t.Fatalf("sent %v", sent)
	}
	ok(t, nil, press(t, s, f, "workflows", "start", "acme/security#1", map[string]string{"ref": "v1"}).GetError())
	if f.lastBody()["ref"] != "v1" {
		t.Error("the branch was not used")
	}
	if r := press(t, s, f, "workflows", "start", "acme/security#1", map[string]string{"inputs": "high"}); !strings.Contains(r.GetError().GetMessage(), "name=value") {
		t.Errorf("%v", r)
	}
	ok(t, nil, press(t, s, f, "workflows", "disable", "acme/security#1", nil).GetError())
	ok(t, nil, press(t, s, f, "workflows", "enable", "acme/security#2", nil).GetError())
	if f.count("PUT /repos/acme/security/actions/workflows/1/disable") != 1 || f.count("PUT /repos/acme/security/actions/workflows/2/enable") != 1 {
		t.Error("not switched")
	}
}

func TestUnknownPageAndManyRepositories(t *testing.T) {
	f, s := newFake(t), newServer()
	r, _ := s.Show(bg, &trackerv1.ShowRequest{Target: f.target(), Page: "moon"})
	if r.GetError().GetHttpStatus() != 404 {
		t.Fatalf("%v", r)
	}
	var many []string
	for n := range 30 {
		many = append(many, "acme/r"+string(rune('a'+n%26))+string(rune('a'+n/26)))
	}
	b := show(t, s, f, "repositories", many...).GetBlocks()[0]
	if len(b.GetTable().GetRows()) != maxRepos || !strings.Contains(b.GetText(), "20 of 31") {
		t.Fatalf("%d rows, %q", len(b.GetTable().GetRows()), b.GetText())
	}
}
