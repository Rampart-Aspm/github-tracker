//go:build live

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

// These tests talk to the container at LIVE_ADDR, and it talks to the real GitHub. CI gives it the token of the workflow and this repository, so
// real issues are opened here, and closed again.

func dial(t *testing.T) trackerv1.TrackerServiceClient {
	t.Helper()
	conn, err := grpc.NewClient(os.Getenv("LIVE_ADDR"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return trackerv1.NewTrackerServiceClient(conn)
}

func soon(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func liveTarget(more map[string]any) *trackerv1.TargetContext {
	cfg := map[string]any{"repository": os.Getenv("LIVE_REPO"), "allowPublic": true}
	for k, v := range more {
		cfg[k] = v
	}
	raw, _ := json.Marshal(cfg)
	return &trackerv1.TargetContext{ConfigJson: raw, Secrets: map[string]string{"credentials": os.Getenv("LIVE_TOKEN")}}
}

// until asks again until it is so, because GitHub does many things a moment later.
func until(t *testing.T, what string, most time.Duration, is func() bool) {
	t.Helper()
	for end := time.Now().Add(most); time.Now().Before(end); time.Sleep(3 * time.Second) {
		if is() {
			return
		}
	}
	t.Fatalf("not within %s: %s", most, what)
}

func TestSmoke(t *testing.T) {
	c := dial(t)
	h, err := c.HealthCheck(soon(t), &trackerv1.HealthCheckRequest{}, grpc.WaitForReady(true))
	if err != nil || h.GetStatus() != trackerv1.HealthCheckResponse_SERVING {
		t.Fatal(h, err)
	}
	m, err := c.GetMetadata(soon(t), &trackerv1.GetMetadataRequest{})
	if err != nil || m.GetProvider() != "github" {
		t.Fatal(m, err)
	}
	// It reaches the real GitHub, checks its certificate, and says what a refused token means.
	raw, _ := json.Marshal(map[string]string{"repository": "octocat/hello-world"})
	r, err := c.Check(soon(t), &trackerv1.CheckRequest{Target: &trackerv1.TargetContext{ConfigJson: raw, Secrets: map[string]string{"credentials": "not-a-token"}}})
	if err != nil || r.GetOk() || r.GetError().GetHttpStatus() != 401 || r.GetError().GetScope() != "tracker" {
		t.Fatal(r, err)
	}
	t.Logf("version %s", m.GetVersion())
}

func TestLiveIssue(t *testing.T) {
	c, target, repo := dial(t), liveTarget(nil), os.Getenv("LIVE_REPO")
	chk, err := c.Check(soon(t), &trackerv1.CheckRequest{Target: target})
	ok(t, err, chk.GetError())
	closed, err := c.Check(soon(t), &trackerv1.CheckRequest{Target: liveTarget(map[string]any{"allowPublic": false})})
	if err != nil || closed.GetOk() || !strings.Contains(closed.GetError().GetMessage(), "is public") {
		t.Fatal("a public repository was taken without being asked for: ", closed, err)
	}

	id := "rampart-ci-" + os.Getenv("LIVE_RUN")
	find := func() *trackerv1.FindIssueByLabelResponse {
		r, err := c.FindIssueByLabel(soon(t), &trackerv1.FindIssueByLabelRequest{Target: target, Label: id})
		ok(t, err, r.GetError())
		return r
	}
	if r := find(); r.GetFound() {
		t.Fatalf("%s is there before it is opened", r.GetTicketUrl())
	}
	iss := &trackerv1.IssuePayload{Title: "Test ticket of CI, run " + os.Getenv("LIVE_RUN"), Description: "Opened by the live test of this repository, and closed by it. Nothing is wrong. Names such as @octocat are not told.",
		Severity: "low", RiskScore: 1, RiskBand: "low", AppName: "github-tracker", IdempotencyLabel: id}
	made, err := c.CreateIssue(soon(t), &trackerv1.CreateIssueRequest{Target: target, Issue: iss})
	for try := 1; try < 3 && err == nil && made.GetError() != nil && !made.GetError().GetFatal(); try++ { // as Rampart does: look first, then again
		t.Logf("try %d: %v", try, made.GetError())
		time.Sleep(time.Minute)
		if r := find(); r.GetFound() {
			made = &trackerv1.CreateIssueResponse{TicketId: r.GetTicketId(), TicketUrl: r.GetTicketUrl()}
			break
		}
		made, err = c.CreateIssue(soon(t), &trackerv1.CreateIssueRequest{Target: target, Issue: iss})
	}
	ok(t, err, made.GetError())
	ref := made.GetTicketId()
	t.Logf("opened %s", made.GetTicketUrl())
	state := func() *trackerv1.PolledTicketState {
		r, err := c.PollStates(soon(t), &trackerv1.PollStatesRequest{Target: target, TicketRefs: []string{ref}})
		ok(t, err, r.GetError())
		return r.GetStates()[0]
	}
	shut := func() {
		r, err := c.Close(context.Background(), &trackerv1.CloseRequest{Target: target, TicketRef: ref})
		ok(t, err, r.GetError())
	}
	t.Cleanup(shut)
	if !strings.EqualFold(ref[:strings.Index(ref, "#")], repo) {
		t.Errorf("ticket %s", ref)
	}
	// A retry must not open a second one. Rampart tries again a minute later at the soonest, so it must be known by then.
	opened := time.Now()
	until(t, "the ticket is found again", time.Minute, func() bool { return find().GetTicketId() == ref })
	t.Logf("found again after %s", time.Since(opened).Round(time.Second))

	pasted := func(text string) *trackerv1.FindTicketResponse {
		r, err := c.FindTicket(soon(t), &trackerv1.FindTicketRequest{Target: target, Text: text})
		ok(t, err, r.GetError())
		return r
	}
	for _, text := range []string{made.GetTicketUrl(), ref, ref[strings.Index(ref, "#"):]} {
		if r := pasted(text); !r.GetFound() || r.GetTicketId() != ref || r.GetTicketUrl() != made.GetTicketUrl() || !strings.Contains(r.GetTitle(), iss.GetTitle()) {
			t.Errorf("%s: %v", text, r)
		}
	}
	for text, why := range map[string]string{"#99999999": "", "#8": "pull request"} { // 8 is one of this repository
		if repo != "Rampart-Aspm/github-tracker" && why != "" {
			continue
		}
		if r := pasted(text); r.GetFound() || !strings.Contains(r.GetReason(), why) || why == "" && r.GetReason() != "" {
			t.Errorf("%s: %v", text, r)
		}
	}
	// Nobody real is assigned: GitHub would write to them at each run.
	for email, assigned := range map[string]bool{"": true, "not-on-github@example.com": false} {
		if r, err := c.Assign(soon(t), &trackerv1.AssignRequest{Target: target, TicketRef: ref, Email: email}); err != nil || r.GetError() != nil || r.GetAssigned() != assigned || assigned == (r.GetReason() != "") {
			t.Errorf("given to %q: %v %v", email, r, err)
		}
	}

	com, err := c.Comment(soon(t), &trackerv1.CommentRequest{Target: target, TicketRef: ref, Body: "A comment of the live test."})
	ok(t, err, com.GetError())
	page := func() *trackerv1.PageRow {
		r, err := c.Show(soon(t), &trackerv1.ShowRequest{Target: target, Page: "issues"})
		ok(t, err, r.GetError())
		for _, row := range r.GetBlocks()[0].GetTable().GetRows() {
			if row.GetId() == ref {
				return row
			}
		}
		return nil
	}
	until(t, "the issue is on the page Issues", time.Minute, func() bool { return page() != nil })
	if row := page(); slices.Contains(row.GetActions(), "close") {
		t.Error("the ticket of a finding can be closed by hand")
	}
	act, err := c.Act(soon(t), &trackerv1.ActRequest{Target: target, Page: "issues", Action: "label", Row: ref, Values: map[string]string{"label": "ci"}})
	ok(t, err, act.GetError())

	shut()
	if s := state(); !s.GetClosed() || s.GetResolution() != "completed" || s.GetCategory() != "done" || s.GetReason() != fixed || s.GetClosedByName() == "" || s.GetCurrentRef() != "" || s.GetPlatformId() == "" {
		t.Fatalf("closed: %v", s)
	}
	re, err := c.Reopen(soon(t), &trackerv1.ReopenRequest{Target: target, TicketRef: ref})
	ok(t, err, re.GetError())
	if s := state(); s.GetClosed() || s.GetExternalStatus() != "open" || s.GetCategory() != "todo" || s.GetReason() != "" || s.GetTicketUrl() != made.GetTicketUrl() {
		t.Fatalf("reopened: %v", s)
	}

	// The search is only asked for tickets that are older than the newest hundred. It must know the line in the text.
	until(t, "the search of GitHub finds the line", 4*time.Minute, func() bool {
		req, _ := http.NewRequestWithContext(soon(t), http.MethodGet, "https://api.github.com/search/issues?q="+url.QueryEscape(`"`+id+`" in:body is:issue user:`+strings.Split(repo, "/")[0]), nil)
		req.Header.Set("Authorization", "Bearer "+os.Getenv("LIVE_TOKEN"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		var r struct{ Items []issue }
		return json.NewDecoder(resp.Body).Decode(&r) == nil && len(r.Items) == 1 && marked(r.Items[0].Body, id)
	})
}

func TestLiveLookup(t *testing.T) {
	c, target := dial(t), liveTarget(nil)
	look := func(kind, value string) []*trackerv1.LookupItem {
		r, err := c.Lookup(soon(t), &trackerv1.LookupRequest{Target: target, Kind: kind, ForValue: value})
		ok(t, err, r.GetError())
		return r.GetItems()
	}
	if items := look("team", strings.Split(os.Getenv("LIVE_REPO"), "/")[1]); len(items) == 0 || !items[0].GetExact() {
		t.Errorf("repositories: %d, the first is not the one that was asked for", len(items))
	}
	if items := look("severity", ""); len(items) == 0 {
		t.Error("no labels")
	}
	// GitHub's own account for examples has a commit with this address in its example repository.
	r, err := c.Lookup(soon(t), &trackerv1.LookupRequest{Target: liveTarget(map[string]any{"repository": "octocat/Hello-World"}), Kind: "person", ForValue: "octocat@nowhere.com"})
	ok(t, err, r.GetError())
	if items := r.GetItems(); len(items) == 0 || items[0].GetId() != "octocat" || !items[0].GetExact() {
		t.Errorf("the account behind an address: %v", items)
	}
	if items := look("person", "nobody@example.invalid"); len(items) > 0 && items[0].GetExact() {
		t.Error("an address of nobody is somebody")
	}
}

// Starts, stops and repeats the workflow probe.yml, which only waits.
func TestLiveActions(t *testing.T) {
	c, target, mark := dial(t), liveTarget(nil), "live-"+os.Getenv("LIVE_RUN")
	press := func(page, action, row string, v map[string]string) *trackerv1.ActResponse {
		r, err := c.Act(soon(t), &trackerv1.ActRequest{Target: target, Page: page, Action: action, Row: row, Values: v})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	row := func(page string, is func(cells []string) bool) *trackerv1.PageRow {
		r, err := c.Show(soon(t), &trackerv1.ShowRequest{Target: target, Page: page})
		ok(t, err, r.GetError())
		for _, w := range r.GetBlocks()[0].GetTable().GetRows() {
			var cells []string
			for _, x := range w.GetCells() {
				cells = append(cells, x.GetText())
			}
			if is(cells) {
				return w
			}
		}
		return nil
	}
	flow := row("workflows", func(c []string) bool { return c[2] == ".github/workflows/probe.yml" })
	if flow == nil || !slices.Contains(flow.GetActions(), "start") {
		t.Fatalf("the workflow probe is not there: %v", flow)
	}
	if r := press("workflows", "start", flow.GetId(), map[string]string{"inputs": "colour=red"}); !strings.Contains(r.GetError().GetMessage(), "422") {
		t.Errorf("an input that the workflow does not have: %v", r)
	}
	ok(t, nil, press("workflows", "start", flow.GetId(), map[string]string{"inputs": "mark=" + mark}).GetError())

	run := func() *trackerv1.PageRow {
		return row("runs", func(c []string) bool { return c[1] == mark })
	}
	until(t, "the run that was started", 2*time.Minute, func() bool { return run() != nil })
	id := run().GetId()
	until(t, "the run can be stopped", 2*time.Minute, func() bool { return run().GetCells()[2].GetText() == "Running" })
	ok(t, nil, press("runs", "cancel", id, nil).GetError())
	until(t, "the run is stopped", 3*time.Minute, func() bool { return run().GetCells()[2].GetText() == "Stopped" })
	ok(t, nil, press("runs", "rerun", id, nil).GetError())
	until(t, "the run runs again", 2*time.Minute, func() bool { return strings.HasSuffix(run().GetCells()[0].GetText(), "try 2") })
	until(t, "the second try can be stopped", 2*time.Minute, func() bool { return slices.Contains(run().GetActions(), "cancel") })
	ok(t, nil, press("runs", "cancel", id, nil).GetError())
}
