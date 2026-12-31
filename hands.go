package main

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

// What a person does with a ticket from Rampart: link one that is there, give it to somebody.

// web is the host of the pages that people open. The API of github.com and of ghe.com has a host of its own, and Enterprise Server has not.
func (t *target) web() string {
	u, err := url.Parse(t.api)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(u.Host), "api.")
}

// pasted reads what a person typed: the address of an issue, owner/name#12, name#12, #12 or 12. why says what is wrong with it.
func (t *target) pasted(text string) (repo string, number int, why string) {
	text = strings.TrimSpace(text)
	_, rest, isURL := strings.Cut(text, "://")
	if !isURL && strings.HasPrefix(strings.ToLower(text), t.web()+"/") {
		rest, isURL = text, true
	}
	if !isURL {
		name, num, found := strings.Cut(text, "#")
		if !found {
			name, num = "", text
		}
		if repo = t.full(name); repo == "" {
			repo = t.repo
		}
		if number, _ = strconv.Atoi(num); number <= 0 || !validRepo(repo) {
			return "", 0, "Write the number of an issue, as 12 or owner/name#12, or paste its address."
		}
		return repo, number, ""
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	parts := strings.Split(rest, "/")
	if !strings.EqualFold(strings.TrimPrefix(strings.ToLower(parts[0]), "www."), t.web()) {
		return "", 0, "This is not an address of " + t.web() + ", which this connection uses."
	}
	if len(parts) >= 5 && parts[3] == "issues" {
		if number, _ = strconv.Atoi(parts[4]); number > 0 && validRepo(parts[1]+"/"+parts[2]) {
			return parts[1] + "/" + parts[2], number, ""
		}
	}
	return "", 0, "This is not the address of an issue."
}

// FindTicket finds an issue that is there already. It must be in a repository that this connection uses: Rampart will comment on it and close it.
func (s *server) FindTicket(ctx context.Context, req *trackerv1.FindTicketRequest) (*trackerv1.FindTicketResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.FindTicketResponse{Error: badRequest(err.Error())}, nil
	}
	no := func(why string) (*trackerv1.FindTicketResponse, error) {
		return &trackerv1.FindTicketResponse{Reason: why}, nil
	}
	uses := func(repo string) bool {
		return slices.ContainsFunc(t.used(req.GetPlaces()), func(r string) bool { return strings.EqualFold(r, repo) })
	}
	repo, n, why := t.pasted(req.GetText())
	if why != "" {
		return no(why)
	}
	if !uses(repo) {
		return no(repo + " is not a repository of this connection.")
	}
	var i issue
	err = s.gh.do(ctx, t, http.MethodGet, issuePath(repo, n), nil, &i)
	if c := statusOf(err); c == http.StatusNotFound || c == http.StatusGone {
		return no("")
	}
	if err != nil {
		return &trackerv1.FindTicketResponse{Error: callError(err, !strings.EqualFold(repo, t.repo))}, nil
	}
	if i.PullRequest != nil {
		return no(ref(repo, n) + " is a pull request, and not an issue.")
	}
	if _, now, ok := strings.Cut(i.RepoURL, "/repos/"); ok && validRepo(now) && !strings.EqualFold(now, repo) { // it was moved
		if repo = now; !uses(repo) {
			return no("The issue was moved to " + repo + ", which is not a repository of this connection.")
		}
	}
	r, err := s.repository(ctx, t, repo)
	if err != nil {
		return &trackerv1.FindTicketResponse{Error: callError(err, !strings.EqualFold(repo, t.repo))}, nil
	}
	if why := r.refuses(t); why != "" { // the comment of Rampart would name the vulnerabilities there
		return no(why + ".")
	}
	if r.FullName != "" {
		repo = r.FullName // as GitHub writes it, so that one issue has one name
	}
	return &trackerv1.FindTicketResponse{Found: true, TicketId: ref(repo, i.Number), TicketUrl: i.HTMLURL, Title: i.Title}, nil
}

// Assign gives an issue to one person, or to nobody.
func (s *server) Assign(ctx context.Context, req *trackerv1.AssignRequest) (*trackerv1.AssignResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.AssignResponse{Error: badRequest(err.Error())}, nil
	}
	repo, n, err := parseRef(t, req.GetTicketRef())
	if err != nil {
		e := badRequest(err.Error())
		e.Scope = "ticket"
		return &trackerv1.AssignResponse{Error: e}, nil
	}
	failed := func(err error) (*trackerv1.AssignResponse, error) {
		return &trackerv1.AssignResponse{Error: callError(err, true)}, nil
	}
	who := []string{}
	if req.GetEmail() != "" || req.GetAccount() != "" {
		person := &trackerv1.IssuePayload{OwnerEmail: req.GetEmail()}
		if req.GetAccount() != "" {
			person.Mapped = map[string]string{"person": req.GetAccount()}
		}
		s.gh.forget(ctx, t) // the person may have just added the account in GitHub
		login, why, err := s.assignee(ctx, t, repo, person)
		if err != nil {
			return failed(err)
		}
		if login == "" {
			return &trackerv1.AssignResponse{Reason: why + "."}, nil
		}
		who = append(who, login)
	}
	var i issue
	if err := s.gh.do(ctx, t, http.MethodPatch, issuePath(repo, n), map[string]any{"assignees": who}, &i); err != nil {
		return failed(err)
	}
	has := i.people()
	if !slices.EqualFunc(has, who, strings.EqualFold) { // GitHub says "done" to an account that may not assign, and changes nothing
		return &trackerv1.AssignResponse{Reason: "GitHub left the assignees as they were. The account of the token needs the right to push to " + repo + "."}, nil
	}
	return &trackerv1.AssignResponse{Assigned: true, AssigneeName: strings.Join(has, ", ")}, nil
}

func (i issue) people() []string {
	out := []string{}
	for _, a := range i.Assignees {
		out = append(out, a.Login)
	}
	return out
}
