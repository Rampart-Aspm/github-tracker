package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

// The pages that this container adds to Rampart: the repositories it uses, the issues in them, and GitHub Actions. Only repositories of the
// connection are read or changed, and only issues that this container opened.

const (
	maxRepos  = 20 // of one page: each is a call or two
	maxIssues = 100
	maxRuns   = 100
)

var pages = []*trackerv1.ScreenPage{
	{Id: "repositories", Title: "Repositories", Help: "Whether each repository that is used takes tickets."},
	{Id: "issues", Title: "Issues", Help: "The open issues that came from Rampart. Open one by hand, comment, assign and label."},
	{Id: "runs", Title: "Workflow runs", Help: "The last runs of GitHub Actions. Run one again, or stop it."},
	{Id: "workflows", Title: "Workflows", Help: "The workflows of GitHub Actions. Start one, or switch it off and on."},
}

func cell(text string) *trackerv1.PageCell { return &trackerv1.PageCell{Text: text} }
func toned(text, tone string) *trackerv1.PageCell {
	return &trackerv1.PageCell{Text: text, Tone: tone}
}
func linked(text, link string) *trackerv1.PageCell {
	return &trackerv1.PageCell{Text: text, Link: link}
}

func (s *server) Show(ctx context.Context, req *trackerv1.ShowRequest) (*trackerv1.ShowResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.ShowResponse{Error: badRequest(err.Error())}, nil
	}
	repos, block := t.used(req.GetPlaces()), &trackerv1.PageBlock{}
	if len(repos) > maxRepos {
		block.Text = fmt.Sprintf("The first %d of %d repositories are read.", maxRepos, len(repos))
		repos = repos[:maxRepos]
	}
	out := &trackerv1.ShowResponse{Blocks: []*trackerv1.PageBlock{block}}
	switch req.GetPage() {
	case "repositories":
		block.Table, err = s.showRepositories(ctx, t, repos)
	case "issues":
		block.Table, err = s.showIssues(ctx, t, repos, block)
		out.Actions = issueActions(t, repos)
	case "runs":
		block.Table, err = s.showRuns(ctx, t, repos, block)
		out.Actions = runActions
	case "workflows":
		block.Table, err = s.showWorkflows(ctx, t, repos, block)
		out.Actions = workflowActions
	default:
		return &trackerv1.ShowResponse{Error: &trackerv1.TrackerCallError{HttpStatus: http.StatusNotFound, Fatal: true, Message: "GitHub has no page " + req.GetPage()}}, nil
	}
	if err != nil {
		return &trackerv1.ShowResponse{Error: callError(err, false)}, nil
	}
	return out, nil
}

func (s *server) showRepositories(ctx context.Context, t *target, repos []string) (*trackerv1.PageTable, error) {
	table := &trackerv1.PageTable{Columns: []string{"Repository", "Tickets", "Who can read"}}
	for _, name := range repos {
		r, err := s.repository(ctx, t, name)
		if err != nil && !unanswered(err) {
			return nil, err
		}
		row := &trackerv1.PageRow{Id: name}
		switch why := r.refuses(t); {
		case err != nil:
			row.Cells = []*trackerv1.PageCell{cell(name), toned("There is no such repository, or this token may not see it", "bad"), cell("")}
		case why != "":
			row.Cells = []*trackerv1.PageCell{linked(name, r.HTMLURL), toned(why, "bad"), readers(r)}
		default:
			row.Cells = []*trackerv1.PageCell{linked(name, r.HTMLURL), toned("Can be opened", "good"), readers(r)}
		}
		table.Rows = append(table.Rows, row)
	}
	return table, nil
}

func readers(r repository) *trackerv1.PageCell {
	if r.public() {
		return toned("Everybody", "warning")
	}
	return cell("Members of " + strings.SplitN(r.FullName, "/", 2)[0] + " with access")
}

// each reads something of every repository. One that does not answer for this token is named, and does not hide the others.
func each(repos []string, block *trackerv1.PageBlock, read func(repo string) error) error {
	var silent []string
	for _, repo := range repos {
		if err := read(repo); err != nil {
			if !unanswered(err) && statusOf(err) != http.StatusGone {
				return err
			}
			silent = append(silent, repo)
		}
	}
	if len(silent) > 0 {
		block.Text = strings.TrimSpace(block.Text + " This token may not read them in " + strings.Join(silent, ", ") + ".")
	}
	return nil
}

func (s *server) showIssues(ctx context.Context, t *target, repos []string, block *trackerv1.PageBlock) (*trackerv1.PageTable, error) {
	table := &trackerv1.PageTable{Columns: []string{"Issue", "Title", "Assignee", "Labels", "Opened"}, Empty: "No open issue came from Rampart."}
	type row struct {
		at  string
		row *trackerv1.PageRow
	}
	var rows []row
	err := each(repos, block, func(repo string) error {
		var open []issue
		if err := s.gh.do(ctx, t, http.MethodGet, "/repos/"+repo+"/issues?state=open&per_page=100&labels="+ownLabel, nil, &open); err != nil {
			return err
		}
		for _, i := range open {
			if i.PullRequest != nil {
				continue
			}
			var people, labels []string
			for _, a := range i.Assignees {
				people = append(people, a.Login)
			}
			for _, l := range i.Labels {
				if l.Name != ownLabel {
					labels = append(labels, l.Name)
				}
			}
			can := []string{"comment", "assign", "label"}
			if !ofFinding(i) { // Rampart closes the ticket of a finding by itself, when the finding is closed
				can = append(can, "close")
			}
			id := ref(repo, i.Number)
			rows = append(rows, row{i.CreatedAt, &trackerv1.PageRow{Id: id, Actions: can, Cells: []*trackerv1.PageCell{
				linked(id, i.HTMLURL), cell(cut(i.Title, 120)), cell(strings.Join(people, ", ")), cell(strings.Join(labels, ", ")), cell(day(i.CreatedAt)),
			}}})
		}
		return nil
	})
	slices.SortStableFunc(rows, func(a, b row) int { return strings.Compare(b.at, a.at) })
	if len(rows) > maxIssues {
		block.Text = strings.TrimSpace(fmt.Sprintf("%s The newest %d issues are shown.", block.Text, maxIssues))
		rows = rows[:maxIssues]
	}
	for _, r := range rows {
		table.Rows = append(table.Rows, r.row)
	}
	return table, err
}

// ofFinding says whether an issue is a ticket of Rampart, and not one that a person opened on the page.
func ofFinding(i issue) bool { return ticketLine.MatchString(i.Body) }

func day(rfc3339 string) string {
	at, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return ""
	}
	return at.UTC().Format("2006-01-02 15:04") + " UTC"
}

func issueActions(t *target, repos []string) []*trackerv1.PageAction {
	open := &trackerv1.PageAction{Id: "open", Title: "Open an issue", Help: "One that belongs to no finding. Tickets of findings are opened by Rampart.", Fields: []*trackerv1.ActionField{
		{Name: "repository", Title: "Repository", Kind: "choice", Required: true, Value: t.repo},
		{Name: "title", Title: "Title", Kind: "text", Required: true},
		{Name: "text", Title: "Text", Kind: "long_text"},
		{Name: "person", Title: "Assignee", Kind: "lookup", LookupKind: "person"},
	}}
	for _, r := range repos {
		open.Fields[0].Choices = append(open.Fields[0].Choices, &trackerv1.LookupItem{Id: r, Name: r})
	}
	return []*trackerv1.PageAction{
		open,
		{Id: "comment", Title: "Comment", OnRow: true, Fields: []*trackerv1.ActionField{{Name: "text", Title: "Comment", Kind: "long_text", Required: true}}},
		{Id: "assign", Title: "Assign", OnRow: true, Fields: []*trackerv1.ActionField{
			{Name: "person", Title: "Assignee", Help: "The issue gets this person, and no other. Leave it empty to take everybody off.", Kind: "lookup", LookupKind: "person"}}},
		{Id: "label", Title: "Add a label", OnRow: true, Fields: []*trackerv1.ActionField{{Name: "label", Title: "Label", Kind: "lookup", LookupKind: "label", Required: true}}},
		{Id: "close", Title: "Close", OnRow: true, Fields: []*trackerv1.ActionField{{Name: "reason", Title: "Why", Kind: "choice", Required: true, Value: "completed",
			Choices: []*trackerv1.LookupItem{{Id: "completed", Name: "It is done"}, {Id: "not_planned", Name: "It will not be done"}}}}},
	}
}

var runActions = []*trackerv1.PageAction{
	{Id: "rerun", Title: "Run again", OnRow: true, Confirm: "Run every job of this run again?"},
	{Id: "rerun-failed", Title: "Run the failed jobs again", OnRow: true},
	{Id: "cancel", Title: "Stop", OnRow: true, Confirm: "Stop this run?"},
}

// state words of GitHub Actions, in plain words and with a tone.
var runWords = map[string][2]string{
	"success": {"Passed", "good"}, "failure": {"Failed", "bad"}, "timed_out": {"Took too long", "bad"}, "startup_failure": {"Could not start", "bad"},
	"cancelled": {"Stopped", ""}, "skipped": {"Skipped", ""}, "neutral": {"Done", ""}, "stale": {"Given up by GitHub", ""},
	"action_required": {"Waits for an approval", "warning"}, "waiting": {"Waits for an approval", "warning"},
	"queued": {"In the queue", ""}, "pending": {"In the queue", ""}, "requested": {"In the queue", ""}, "in_progress": {"Running", ""},
}

func (s *server) showRuns(ctx context.Context, t *target, repos []string, block *trackerv1.PageBlock) (*trackerv1.PageTable, error) {
	table := &trackerv1.PageTable{Columns: []string{"Run", "About", "Result", "Repository", "Branch", "Started by", "Started"}, Empty: "Nothing has run yet."}
	type run struct {
		ID         int64   `json:"id"`
		Name       string  `json:"name"`
		Title      string  `json:"display_title"`
		Number     int     `json:"run_number"`
		Attempt    int     `json:"run_attempt"`
		Branch     string  `json:"head_branch"`
		Event      string  `json:"event"`
		Status     string  `json:"status"`
		Conclusion string  `json:"conclusion"`
		HTMLURL    string  `json:"html_url"`
		CreatedAt  string  `json:"created_at"`
		Actor      account `json:"triggering_actor"`
		repo       string
	}
	var all []run
	err := each(repos, block, func(repo string) error {
		var page struct {
			Runs []run `json:"workflow_runs"`
		}
		if err := s.gh.do(ctx, t, http.MethodGet, "/repos/"+repo+"/actions/runs?per_page=50", nil, &page); err != nil {
			return err
		}
		for _, r := range page.Runs {
			r.repo = repo
			all = append(all, r)
		}
		return nil
	})
	slices.SortStableFunc(all, func(a, b run) int { return strings.Compare(b.CreatedAt, a.CreatedAt) })
	for _, r := range all[:min(len(all), maxRuns)] {
		word, can := r.Conclusion, []string{"rerun"}
		if r.Status != "completed" {
			word, can = r.Status, []string{"cancel"}
		} else if r.Conclusion == "failure" || r.Conclusion == "timed_out" || r.Conclusion == "cancelled" {
			can = []string{"rerun-failed", "rerun"}
		}
		w, known := runWords[word]
		if !known {
			w = [2]string{word, ""}
		}
		name := fmt.Sprintf("%s #%d", r.Name, r.Number)
		if r.Attempt > 1 {
			name += fmt.Sprintf(", try %d", r.Attempt)
		}
		table.Rows = append(table.Rows, &trackerv1.PageRow{Id: r.repo + "#" + strconv.FormatInt(r.ID, 10), Actions: can, Cells: []*trackerv1.PageCell{
			linked(name, r.HTMLURL), cell(cut(r.Title, 100)), toned(w[0], w[1]), cell(r.repo), cell(r.Branch), cell(strings.TrimSpace(r.Actor.Login + " (" + r.Event + ")")), cell(day(r.CreatedAt)),
		}})
	}
	return table, err
}

var workflowActions = []*trackerv1.PageAction{
	{Id: "start", Title: "Start", OnRow: true, Help: "Only a workflow with workflow_dispatch can be started.", Fields: []*trackerv1.ActionField{
		{Name: "ref", Title: "Branch or tag", Help: "Empty: the default branch.", Kind: "text"},
		{Name: "inputs", Title: "Inputs", Help: "One in each line, as name=value.", Kind: "long_text"},
	}},
	{Id: "disable", Title: "Switch off", OnRow: true, Confirm: "Switch this workflow off? It does not run until it is switched on again."},
	{Id: "enable", Title: "Switch on", OnRow: true},
}

func (s *server) showWorkflows(ctx context.Context, t *target, repos []string, block *trackerv1.PageBlock) (*trackerv1.PageTable, error) {
	table := &trackerv1.PageTable{Columns: []string{"Workflow", "Repository", "File", "State"}, Empty: "There are no workflows in these repositories."}
	err := each(repos, block, func(repo string) error {
		var page struct {
			Workflows []struct {
				ID      int64  `json:"id"`
				Name    string `json:"name"`
				Path    string `json:"path"`
				State   string `json:"state"`
				HTMLURL string `json:"html_url"`
			} `json:"workflows"`
		}
		if err := s.gh.do(ctx, t, http.MethodGet, "/repos/"+repo+"/actions/workflows?per_page=100", nil, &page); err != nil {
			return err
		}
		for _, w := range page.Workflows {
			row := &trackerv1.PageRow{Id: repo + "#" + strconv.FormatInt(w.ID, 10)}
			var state *trackerv1.PageCell
			switch {
			case w.State == "active" && !strings.HasPrefix(w.Path, ".github/"): // GitHub's own, as Dependabot: nobody starts it or stops it here
				state = toned("On", "good")
			case w.State == "active":
				state, row.Actions = toned("On", "good"), []string{"start", "disable"}
			case w.State == "deleted":
				continue
			case w.State == "disabled_inactivity":
				state, row.Actions = toned("Switched off by GitHub: nothing changed for 60 days", "warning"), []string{"enable"}
			default:
				state, row.Actions = toned("Off", "warning"), []string{"enable"}
			}
			row.Cells = []*trackerv1.PageCell{linked(w.Name, w.HTMLURL), cell(repo), cell(w.Path), state}
			table.Rows = append(table.Rows, row)
		}
		return nil
	})
	table.Rows = table.Rows[:min(len(table.Rows), 200)]
	return table, err
}

func refused(msg string) (*trackerv1.ActResponse, error) {
	return &trackerv1.ActResponse{Error: badRequest(msg)}, nil
}

// Act does what a button says. Everything it is given is checked again: the page in the browser may be old, or not be ours.
func (s *server) Act(ctx context.Context, req *trackerv1.ActRequest) (*trackerv1.ActResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return refused(err.Error())
	}
	repos := t.used(req.GetPlaces())
	uses := func(repo string) bool {
		return slices.ContainsFunc(repos, func(r string) bool { return strings.EqualFold(r, repo) })
	}
	v := req.GetValues()
	if req.GetPage() == "issues" && req.GetAction() == "open" {
		if !uses(v["repository"]) {
			return refused("choose one of the repositories that are used")
		}
		return s.openByHand(ctx, t, v)
	}
	repo, num, _ := strings.Cut(req.GetRow(), "#")
	id, err := strconv.ParseInt(num, 10, 64)
	if err != nil || id <= 0 || !uses(repo) {
		return refused("this row is not of a repository that is used")
	}
	switch req.GetPage() {
	case "issues":
		return s.actOnIssue(ctx, t, repo, int(id), req.GetAction(), v)
	case "runs":
		return s.actOnRun(ctx, t, repo, id, req.GetAction())
	case "workflows":
		return s.actOnWorkflow(ctx, t, repo, id, req.GetAction(), v)
	}
	return refused("GitHub has no page " + req.GetPage())
}

// tell gives the result of a call, or what GitHub said against it.
func tell(err error, message, link string) (*trackerv1.ActResponse, error) {
	if err != nil {
		return &trackerv1.ActResponse{Error: callError(err, false)}, nil
	}
	return &trackerv1.ActResponse{Message: message, Link: link}, nil
}

func (s *server) openByHand(ctx context.Context, t *target, v map[string]string) (*trackerv1.ActResponse, error) {
	title, repo := strings.Join(strings.Fields(v["title"]), " "), v["repository"]
	if title == "" {
		return refused("an issue needs a title")
	}
	r, err := s.repository(ctx, t, repo)
	if err != nil {
		return tell(err, "", "")
	}
	if why := r.refuses(t); why != "" {
		return refused(why)
	}
	body := map[string]any{"title": cut(title, maxTitle), "body": cut(v["text"], maxBody), "labels": append([]string{ownLabel}, t.labels...)}
	if v["person"] != "" {
		body["assignees"] = []string{v["person"]}
	}
	var made issue
	err = s.gh.do(ctx, t, http.MethodPost, "/repos/"+repo+"/issues", body, &made)
	return tell(err, "Issue "+ref(repo, made.Number)+" is open.", made.HTMLURL)
}

func (s *server) actOnIssue(ctx context.Context, t *target, repo string, number int, action string, v map[string]string) (*trackerv1.ActResponse, error) {
	name, path := ref(repo, number), issuePath(repo, number)
	var i issue
	if err := s.gh.do(ctx, t, http.MethodGet, path, nil, &i); err != nil {
		return tell(err, "", "")
	}
	if !i.has(ownLabel) || i.PullRequest != nil {
		return refused(name + " did not come from Rampart, so it is left alone")
	}
	switch action {
	case "comment":
		if strings.TrimSpace(v["text"]) == "" {
			return refused("a comment needs a text")
		}
		return tell(s.gh.do(ctx, t, http.MethodPost, path+"/comments", map[string]any{"body": cut(v["text"], maxBody)}, nil), "The comment is on "+name+".", i.HTMLURL)
	case "assign":
		people := []string{}
		done := "Nobody is assigned to " + name + " now."
		if p := v["person"]; p != "" {
			if err := s.gh.do(ctx, t, http.MethodGet, "/repos/"+repo+"/assignees/"+url.PathEscape(p), nil, nil); statusOf(err) == http.StatusNotFound {
				return refused(p + " cannot be assigned in " + repo)
			} else if err != nil {
				return tell(err, "", "")
			}
			people, done = []string{p}, name+" is assigned to "+p+" now."
		}
		return tell(s.gh.do(ctx, t, http.MethodPatch, path, map[string]any{"assignees": people}, nil), done, i.HTMLURL)
	case "label":
		if v["label"] == "" {
			return refused("choose a label")
		}
		return tell(s.gh.do(ctx, t, http.MethodPost, path+"/labels", map[string]any{"labels": []string{v["label"]}}, nil), name+" has the label "+v["label"]+" now.", i.HTMLURL)
	case "close":
		if ofFinding(i) {
			return refused(name + " is the ticket of a finding. Rampart closes it when the finding is closed")
		}
		if v["reason"] != "completed" && v["reason"] != "not_planned" {
			return refused("choose why it is closed")
		}
		return tell(s.gh.do(ctx, t, http.MethodPatch, path, map[string]any{"state": "closed", "state_reason": v["reason"]}, nil), name+" is closed.", i.HTMLURL)
	}
	return refused("there is no action " + action + " for an issue")
}

func (s *server) actOnRun(ctx context.Context, t *target, repo string, id int64, action string) (*trackerv1.ActResponse, error) {
	path := fmt.Sprintf("/repos/%s/actions/runs/%d/", repo, id)
	switch action {
	case "rerun":
		return tell(s.gh.do(ctx, t, http.MethodPost, path+"rerun", nil, nil), "The run starts again.", "")
	case "rerun-failed":
		return tell(s.gh.do(ctx, t, http.MethodPost, path+"rerun-failed-jobs", nil, nil), "The failed jobs start again.", "")
	case "cancel":
		return tell(s.gh.do(ctx, t, http.MethodPost, path+"cancel", nil, nil), "GitHub stops the run. It can take a moment.", "")
	}
	return refused("there is no action " + action + " for a run")
}

func (s *server) actOnWorkflow(ctx context.Context, t *target, repo string, id int64, action string, v map[string]string) (*trackerv1.ActResponse, error) {
	path := fmt.Sprintf("/repos/%s/actions/workflows/%d/", repo, id)
	switch action {
	case "enable":
		return tell(s.gh.do(ctx, t, http.MethodPut, path+"enable", nil, nil), "The workflow is on.", "")
	case "disable":
		return tell(s.gh.do(ctx, t, http.MethodPut, path+"disable", nil, nil), "The workflow is off.", "")
	case "start":
		inputs := map[string]string{}
		for line := range strings.Lines(v["inputs"]) {
			if line = strings.TrimSpace(line); line == "" {
				continue
			}
			name, value, ok := strings.Cut(line, "=")
			if name = strings.TrimSpace(name); !ok || name == "" {
				return refused(fmt.Sprintf("%q is not an input: write name=value", cut(line, 60)))
			}
			inputs[name] = strings.TrimSpace(value)
		}
		branch := strings.TrimSpace(v["ref"])
		if branch == "" {
			r, err := s.repository(ctx, t, repo)
			if err != nil {
				return tell(err, "", "")
			}
			branch = r.DefaultBranch
		}
		return tell(s.gh.do(ctx, t, http.MethodPost, path+"dispatches", map[string]any{"ref": branch, "inputs": inputs}, nil), "The workflow starts on "+branch+". It is in Workflow runs in a moment.", "")
	}
	return refused("there is no action " + action + " for a workflow")
}
