package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

// The screen of GitHub in Rampart. It is described here as data, drawn by Rampart, and stored there.

const maxLookup = 50

func (s *server) Describe(_ context.Context, req *trackerv1.DescribeRequest) (*trackerv1.DescribeResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.DescribeResponse{Error: badRequest(err.Error())}, nil
	}
	host := "github.com"
	if u, err := url.Parse(t.api); err == nil && u.Host != "api.github.com" {
		host = strings.TrimPrefix(u.Host, "api.")
	}
	return &trackerv1.DescribeResponse{
		Place: host + ", repository " + t.repo, Preview: true, Pages: pages,
		Mappings: []*trackerv1.MappingKind{
			{Kind: "person", Title: "Assignee", Automatic: true,
				Help:      "The GitHub account that gets the ticket of somebody's finding. It is found by the e-mail address of their commits, or of their public profile.",
				WhenEmpty: "The ticket has no assignee. In a private repository its text names the owner."},
			{Kind: "team", Title: "Repository", Help: "The repository that gets the tickets of a team.", WhenEmpty: "The ticket goes to " + t.repo + "."},
			{Kind: "application", Title: "Repository", Help: "The repository that gets the tickets of an application. It counts before the one of the team.",
				WhenEmpty: "The repository of the team. Without one, the ticket goes to " + t.repo + "."},
			{Kind: "severity", Title: "Label", Help: "A label for the tickets of this severity.", WhenEmpty: "The severity is in the text only."},
		},
	}, nil
}

func (s *server) Lookup(ctx context.Context, req *trackerv1.LookupRequest) (*trackerv1.LookupResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.LookupResponse{Error: badRequest(err.Error())}, nil
	}
	limit := int(req.GetLimit())
	if limit <= 0 || limit > maxLookup {
		limit = maxLookup
	}
	search, value := strings.ToLower(strings.TrimSpace(req.GetSearch())), strings.TrimSpace(req.GetForValue())
	var items []*trackerv1.LookupItem
	var more bool
	switch req.GetKind() {
	case "person":
		items, more, err = s.people(ctx, t, search, value)
	case "team", "application", "repository":
		items, more, err = s.repositories(ctx, t, search, value)
	case "severity", "label":
		items, more, err = s.labels(ctx, t, search, value)
	default:
		return &trackerv1.LookupResponse{Error: badRequest(fmt.Sprintf("GitHub has no counterpart for %q", req.GetKind()))}, nil
	}
	if err != nil {
		return &trackerv1.LookupResponse{Error: callError(err, false)}, nil
	}
	// What fits certainly comes first, so that a cut never hides it.
	slices.SortStableFunc(items, func(a, b *trackerv1.LookupItem) int {
		switch {
		case a.GetExact() == b.GetExact():
			return 0
		case a.GetExact():
			return -1
		}
		return 1
	})
	if len(items) > limit {
		items, more = items[:limit], true
	}
	return &trackerv1.LookupResponse{Items: items, More: more}, nil
}

// pagesOf reads a list that has more than one page. more: there was still another one.
func pagesOf[T any](ctx context.Context, c *client, t *target, path string, most int, read func(*T) int) (more bool, err error) {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for n := 1; n <= most; n++ {
		var page T
		if err := c.list(ctx, t, path+sep+"per_page=100&page="+strconv.Itoa(n), &page); err != nil {
			return false, err
		}
		if read(&page) < 100 {
			return false, nil
		}
	}
	return true, nil
}

type account struct {
	Login string `json:"login"`
	Type  string `json:"type"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

func (s *server) people(ctx context.Context, t *target, search, email string) ([]*trackerv1.LookupItem, bool, error) {
	var items []*trackerv1.LookupItem
	certain := ""
	if strings.Contains(search, "@") {
		email, search = search, ""
	}
	if strings.Contains(email, "@") {
		who, how, err := s.accountOf(ctx, t, t.repo, email)
		if err != nil {
			return nil, false, err
		}
		if who != "" {
			certain = who
			items = append(items, &trackerv1.LookupItem{Id: who, Name: who, Hint: how, Exact: true})
		}
	}
	more, err := pagesOf(ctx, s.gh, t, "/repos/"+t.repo+"/assignees", 5, func(page *[]account) int {
		for _, a := range *page {
			if a.Type == "User" && !strings.EqualFold(a.Login, certain) && strings.Contains(strings.ToLower(a.Login), search) {
				items = append(items, &trackerv1.LookupItem{Id: a.Login, Name: a.Login})
			}
		}
		return len(*page)
	})
	return items, more, err
}

// accountOf finds the account behind an e-mail address, and says how. GitHub links a commit to an account only when the account has proved that
// the address is its own, so such a commit is certain. So is a public profile that shows the address.
func (s *server) accountOf(ctx context.Context, t *target, repo, email string) (login, how string, err error) {
	var commits []struct {
		Commit struct {
			Author struct {
				Email string `json:"email"`
			} `json:"author"`
		} `json:"commit"`
		Author *account `json:"author"`
	}
	err = s.gh.list(ctx, t, "/repos/"+repo+"/commits?per_page=1&author="+url.QueryEscape(email), &commits)
	if err != nil && !unanswered(err) {
		return "", "", err
	}
	for _, c := range commits {
		if c.Author != nil && c.Author.Type == "User" && strings.EqualFold(c.Commit.Author.Email, email) {
			return c.Author.Login, "wrote commits with this address", nil
		}
	}
	var found struct {
		Total int       `json:"total_count"`
		Items []account `json:"items"`
	}
	err = s.gh.list(ctx, t, "/search/users?per_page=2&q="+url.QueryEscape(`"`+strings.ReplaceAll(email, `"`, "")+`" in:email type:user`), &found)
	if err != nil && !unanswered(err) {
		return "", "", err
	}
	if len(found.Items) == 1 {
		var a account
		err = s.gh.list(ctx, t, "/users/"+url.PathEscape(found.Items[0].Login), &a)
		if err != nil && !unanswered(err) {
			return "", "", err
		}
		if strings.EqualFold(a.Email, email) {
			return a.Login, "shows this address on the profile", nil
		}
	}
	return "", "", nil
}

// unanswered is a question that GitHub does not answer for this token or this repository: an empty one, or one whose code it may not read. It is
// not a reason to open no ticket.
func unanswered(err error) bool {
	e := callError(err, true)
	return e.RetryAfterSeconds == 0 && slices.Contains([]int32{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity}, e.HttpStatus)
}

func (s *server) repositories(ctx context.Context, t *target, search, value string) ([]*trackerv1.LookupItem, bool, error) {
	var items []*trackerv1.LookupItem
	owner, _, _ := strings.Cut(t.repo, "/")
	add := func(all []repository) {
		for _, r := range all {
			o, name, _ := strings.Cut(r.FullName, "/")
			if r.refuses(t) != "" || !strings.Contains(strings.ToLower(r.FullName), search) {
				continue
			}
			hint := "private"
			if r.public() {
				hint = "public"
			}
			items = append(items, &trackerv1.LookupItem{Id: r.FullName, Name: r.FullName, Hint: hint,
				Exact: value != "" && (strings.EqualFold(r.FullName, value) || strings.EqualFold(o, owner) && strings.EqualFold(name, value))})
		}
	}
	inside := func(page *struct {
		Repositories []repository `json:"repositories"`
	}) int {
		add(page.Repositories)
		return len(page.Repositories)
	}
	var more bool
	var err error
	if t.app == nil {
		more, err = pagesOf(ctx, s.gh, t, "/user/repos?sort=full_name", 10, func(page *[]repository) int { add(*page); return len(*page) })
	}
	if t.app != nil || err != nil && unanswered(err) { // the token of a workflow is one of an installation too
		items = nil
		more, err = pagesOf(ctx, s.gh, t, "/installation/repositories", 10, inside)
	}
	if err != nil && unanswered(err) {
		r, one := s.repository(ctx, t, t.repo)
		if one != nil {
			return nil, false, one
		}
		add([]repository{r})
		return items, false, nil
	}
	return items, more, err
}

func (s *server) labels(ctx context.Context, t *target, search, severity string) ([]*trackerv1.LookupItem, bool, error) {
	var items []*trackerv1.LookupItem
	severity = strings.ToLower(severity)
	fits := []string{severity, "severity: " + severity, "severity:" + severity, "severity/" + severity, "severity-" + severity}
	taken := false
	more, err := pagesOf(ctx, s.gh, t, "/repos/"+t.repo+"/labels", 5, func(page *[]struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}) int {
		for _, l := range *page {
			if l.Name == ownLabel || !strings.Contains(strings.ToLower(l.Name), search) {
				continue
			}
			exact := severity != "" && !taken && slices.Contains(fits, strings.ToLower(l.Name))
			taken = taken || exact
			items = append(items, &trackerv1.LookupItem{Id: l.Name, Name: l.Name, Hint: cut(l.Description, 80), Exact: exact})
		}
		return len(*page)
	})
	return items, more, err
}

// draft is a ticket before it is sent: what GitHub gets, and what a person reads about it.
type draft struct {
	repo   string
	fields map[string]any
	shown  []*trackerv1.PreviewField
	notes  []string
}

// plan decides where a ticket goes and who gets it. Preview and CreateIssue both use it, so what is shown is what is sent.
func (s *server) plan(ctx context.Context, t *target, iss *trackerv1.IssuePayload) (draft, error) {
	d := draft{fields: map[string]any{}}
	show := func(name, value, because string) {
		d.shown = append(d.shown, &trackerv1.PreviewField{Name: name, Value: value, Because: because})
	}
	chosen, because := iss.GetMapped(), "the repository of the connection"
	switch {
	case chosen["application"] != "":
		d.repo, because = t.full(chosen["application"]), "application "+iss.GetAppName()
	case chosen["team"] != "":
		d.repo, because = t.full(chosen["team"]), "team "+iss.GetTeam()
	case iss.GetProject() != "":
		d.repo, because = t.full(iss.GetProject()), "defaultProject of the connection"
	default:
		d.repo = t.repo
	}
	if !validRepo(d.repo) {
		return d, &apiError{status: http.StatusBadRequest, msg: fmt.Sprintf("%q is not a repository, as owner/name", d.repo)}
	}
	r, err := s.repository(ctx, t, d.repo)
	if err != nil {
		return d, err
	}
	if why := r.refuses(t); why != "" {
		return d, &apiError{status: http.StatusBadRequest, msg: why}
	}
	if validRepo(r.FullName) {
		d.repo = r.FullName // the name it has today, which is the one GitHub uses when it writes to Rampart
	}
	show("Repository", d.repo, because)
	if r.public() {
		d.notes = append(d.notes, "The repository is public: everybody can read this ticket.")
	}

	labels := []string{ownLabel}
	labels = append(labels, t.labels...)
	if l := chosen["severity"]; l != "" {
		labels = append(labels, l)
	}
	slices.Sort(labels[1:])
	labels = slices.Compact(labels)
	d.fields["labels"] = labels
	show("Labels", strings.Join(labels, ", "), "")

	who, note, err := s.assignee(ctx, t, d.repo, iss)
	if err != nil {
		return d, err
	}
	if who != "" {
		d.fields["assignees"] = []string{who}
		show("Assignee", who, iss.GetOwnerEmail())
	} else {
		d.notes = append(d.notes, note)
	}

	kind, milestone := t.kind, t.milestone
	for _, cf := range iss.GetCustomFields() {
		switch {
		case cf.GetName() == "type" && cf.GetStringValue() != "":
			kind = cf.GetStringValue()
		case cf.GetName() == "milestone" && cf.GetNumberValue() > 0:
			milestone = int(cf.GetNumberValue())
		default:
			d.notes = append(d.notes, fmt.Sprintf("%q is left out: an issue has a type (a name) and a milestone (its number).", cf.GetName()))
		}
	}
	if kind != "" {
		d.fields["type"] = kind
		show("Type", kind, "")
	}
	if milestone > 0 {
		d.fields["milestone"] = milestone
		show("Milestone", strconv.Itoa(milestone), "")
	}
	d.fields["title"] = cut(strings.Join(strings.Fields(iss.GetTitle()), " "), maxTitle)
	owner := ""
	if who == "" && !r.public() { // an e-mail address is not for everybody to read
		owner = iss.GetOwnerEmail()
	}
	d.fields["body"] = text(iss, owner)
	return d, nil
}

// assignee is who gets the ticket, or a sentence that says why nobody does.
func (s *server) assignee(ctx context.Context, t *target, repo string, iss *trackerv1.IssuePayload) (login, note string, err error) {
	owner := iss.GetOwnerEmail()
	login, decided := iss.GetMapped()["person"]
	switch {
	case login != "":
	case owner == "":
		return "", "Nobody in Rampart owns this finding, so the ticket has no assignee.", nil
	case decided:
		return "", "Nobody was chosen for " + owner + ", so the ticket has no assignee.", nil
	default:
		if login, _, err = s.accountOf(ctx, t, repo, owner); err != nil {
			return "", "", err
		}
		if login == "" && repo != t.repo {
			if login, _, err = s.accountOf(ctx, t, t.repo, owner); err != nil {
				return "", "", err
			}
		}
		if login == "" {
			return "", "No account was found for " + owner + ", so the ticket has no assignee.", nil
		}
	}
	// GitHub refuses the whole issue for an assignee who may not have it.
	err = s.gh.do(ctx, t, http.MethodGet, "/repos/"+repo+"/assignees/"+url.PathEscape(login), nil, nil)
	if err != nil && unanswered(err) {
		return "", login + " cannot be assigned in " + repo + ", so the ticket has no assignee.", nil
	}
	return login, "", err
}

// text is the body of the issue.
func text(iss *trackerv1.IssuePayload, owner string) string {
	var facts strings.Builder
	fact := func(name, value string) {
		if value = strings.Join(strings.Fields(value), " "); value != "" {
			fmt.Fprintf(&facts, "- **%s:** %s\n", name, quiet(value))
		}
	}
	fact("Severity", iss.GetSeverity())
	if iss.GetRiskBand() != "" {
		fact("Risk", fmt.Sprintf("%.0f (%s)", iss.GetRiskScore(), iss.GetRiskBand()))
	}
	fact("Vulnerability", iss.GetVulnerabilityId())
	fact("Package", iss.GetPurl())
	fact("Place", iss.GetLocationPath())
	fact("Application", iss.GetAppName())
	fact("Team", iss.GetTeam())
	fact("Owner in Rampart", owner)
	end := facts.String()
	if u := iss.GetFindingUrl(); u != "" {
		end += "\n[Open it in Rampart](" + u + ")\n"
	}
	if l := iss.GetIdempotencyLabel(); l != "" {
		end += "\n---\n" + mark(l) + "\n"
	}
	return quiet(cut(strings.TrimSpace(iss.GetDescription()), maxBody-len([]rune(end)))) + "\n\n" + end
}

func (s *server) Preview(ctx context.Context, req *trackerv1.PreviewRequest) (*trackerv1.PreviewResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.PreviewResponse{Error: badRequest(err.Error())}, nil
	}
	d, err := s.plan(ctx, t, req.GetIssue())
	if err != nil {
		return &trackerv1.PreviewResponse{Error: callError(err, !strings.EqualFold(d.repo, t.repo))}, nil
	}
	return &trackerv1.PreviewResponse{Title: d.fields["title"].(string), Body: d.fields["body"].(string), Fields: d.shown, Notes: d.notes}, nil
}
