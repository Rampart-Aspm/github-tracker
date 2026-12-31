package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

// ownLabel is on every issue that this container opens. The pages touch only issues that have it.
const ownLabel = "rampart"

type server struct {
	trackerv1.UnimplementedTrackerServiceServer
	gh *client
}

func newServer() *server { return &server{gh: newClient()} }

const configSchema = `{"type":"object","properties":{` +
	`"repository":{"type":"string","description":"Where tickets go when nothing else is chosen, as owner/name"},` +
	`"apiBaseUrl":{"type":"string","description":"For GitHub Enterprise Server: https://HOST/api/v3"},` +
	`"allowPublic":{"type":"boolean","description":"Open tickets in public repositories too. Everybody can read them"},` +
	`"labels":{"type":"array","items":{"type":"string"},"description":"More labels for every ticket"},` +
	`"type":{"type":"string","description":"The type of every issue, by its name"},` +
	`"milestone":{"type":"integer","description":"The milestone of every issue, by its number"},` +
	`"closeReasons":{"type":"object","additionalProperties":{"enum":["fixed","wont_do","false_positive","not_affected","duplicate","other"]},"description":"What a label means on an issue that is closed, as accepted: wont_do"},` +
	`"appId":{"type":["integer","string"],"description":"Of a GitHub App, instead of a token"},` +
	`"installationId":{"type":["integer","string"],"description":"Of that App. Empty: it is looked up"},` +
	`"owner":{"type":"string"},"repo":{"type":"string"}},` +
	`"anyOf":[{"required":["repository"]},{"required":["owner","repo"]}]}`

const exampleYAML = `apiVersion: rampart.aspm.dev/v1alpha1
kind: TicketTracker
metadata:
  name: github
spec:
  trackerRef: {scope: cluster, name: github}
  config:
    repository: acme/security
  credentialsSecretRef: {name: github, key: token}
`

func (s *server) HealthCheck(context.Context, *trackerv1.HealthCheckRequest) (*trackerv1.HealthCheckResponse, error) {
	return &trackerv1.HealthCheckResponse{Status: trackerv1.HealthCheckResponse_SERVING, Message: "ready"}, nil
}

func (s *server) GetMetadata(context.Context, *trackerv1.GetMetadataRequest) (*trackerv1.GetMetadataResponse, error) {
	return &trackerv1.GetMetadataResponse{
		Provider: "github", DisplayName: "GitHub Issues", Version: version,
		Description:      "Opens and controls GitHub issues, and shows and runs the workflows of GitHub Actions.",
		Capabilities:     []string{"create_issue", "find_by_label", "comment", "close", "reopen", "poll", "two_way_webhook", "screen", "pages"},
		ConfigSchemaJson: configSchema,
		DeclaredSecrets: []*trackerv1.SecretDeclaration{
			{Name: "credentials", Holds: "A GitHub token that may write issues", Purpose: "Signs in to the GitHub API. Not needed with a GitHub App"},
			{Name: "privateKey", Holds: "The private key of a GitHub App, as PEM", Purpose: "Signs in as the App. Not needed with a token"},
			{Name: "webhook", Holds: "The secret of the webhook in GitHub", Purpose: "Proves that a message came from GitHub"},
		},
		ExampleYaml: exampleYAML,
	}, nil
}

// repository is what the container needs to know about one.
type repository struct {
	FullName      string `json:"full_name"`
	HTMLURL       string `json:"html_url"`
	Visibility    string `json:"visibility"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
	Disabled      bool   `json:"disabled"`
	HasIssues     bool   `json:"has_issues"`
	DefaultBranch string `json:"default_branch"`
}

func (r repository) public() bool { return !r.Private }

// refuses says why no ticket is opened there. Empty: it can be.
func (r repository) refuses(t *target) string {
	switch {
	case r.Archived || r.Disabled:
		return r.FullName + " is archived, so it takes no tickets"
	case !r.HasIssues:
		return "issues are switched off in " + r.FullName
	case r.public() && !t.allowPublic:
		return r.FullName + " is public, so everybody could read the vulnerabilities. Choose a private repository, or set allowPublic: true"
	}
	return ""
}

func (s *server) repository(ctx context.Context, t *target, name string) (repository, error) {
	var r repository
	err := s.gh.list(ctx, t, "/repos/"+name, &r)
	return r, err
}

// Check signs in and looks whether the repository of the connection takes tickets. The account it answers is the one whose own changes Rampart
// leaves out when GitHub reports them.
func (s *server) Check(ctx context.Context, req *trackerv1.CheckRequest) (*trackerv1.CheckResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CheckResponse{Error: badRequest(err.Error())}, nil
	}
	var r repository
	if err := s.gh.do(ctx, t, http.MethodGet, "/repos/"+t.repo, nil, &r); err != nil {
		return &trackerv1.CheckResponse{Error: callError(err, false)}, nil
	}
	if why := r.refuses(t); why != "" {
		e := badRequest(why)
		e.Scope = "tracker"
		return &trackerv1.CheckResponse{Error: e}, nil
	}
	return &trackerv1.CheckResponse{Ok: true, AccountId: s.account(ctx, t)}, nil
}

// account is the login behind the sign-in. GitHub does not tell every kind of token, and then it is empty.
func (s *server) account(ctx context.Context, t *target) string {
	var who struct{ Login, Slug string }
	if t.app == nil {
		_ = s.gh.list(ctx, t, "/user", &who)
		return who.Login
	}
	jwt, err := t.app.jwt(s.gh.now())
	if err != nil {
		return ""
	}
	raw, err := s.gh.send(ctx, t.api, "Bearer "+jwt, http.MethodGet, "/app", nil)
	if err != nil || json.Unmarshal(raw, &who) != nil || who.Slug == "" {
		return ""
	}
	return who.Slug + "[bot]"
}

// status is how the issue is, in the words of GitHub's page. Of a closed one that is why: that it is closed is known anyway.
func (i issue) status() string {
	if i.State == "closed" && i.StateReason != "" {
		return strings.ReplaceAll(i.StateReason, "_", " ")
	}
	return i.State
}

type issue struct {
	ID          int64           `json:"id"`
	Number      int             `json:"number"`
	Title       string          `json:"title"`
	HTMLURL     string          `json:"html_url"`
	Body        string          `json:"body"`
	State       string          `json:"state"`
	StateReason string          `json:"state_reason"`
	CreatedAt   string          `json:"created_at"`
	UpdatedAt   string          `json:"updated_at"`
	RepoURL     string          `json:"repository_url"`
	PullRequest json.RawMessage `json:"pull_request"`
	ClosedBy    struct {
		Login string `json:"login"`
	} `json:"closed_by"`
	Assignees []struct {
		Login string `json:"login"`
	} `json:"assignees"`
	Labels []struct {
		Name string `json:"name"`
	} `json:"labels"`
}

func (i issue) has(label string) bool {
	return slices.ContainsFunc(i.Labels, func(l struct {
		Name string `json:"name"`
	}) bool {
		return strings.EqualFold(l.Name, label)
	})
}

// ref names an issue wherever it is: tickets go to more than one repository.
func ref(repo string, number int) string { return repo + "#" + strconv.Itoa(number) }

// parseRef reads owner/name#12. A number alone is an issue in the repository of the connection.
func parseRef(t *target, s string) (repo string, number int, err error) {
	repo, num, found := strings.Cut(strings.TrimSpace(s), "#")
	if !found {
		repo, num = t.repo, repo
	}
	number, err = strconv.Atoi(num)
	if err != nil || number <= 0 || !validRepo(repo) {
		return "", 0, fmt.Errorf("%q is not a GitHub issue, as owner/name#12", s)
	}
	return repo, number, nil
}

func issuePath(repo string, number int) string {
	return "/repos/" + repo + "/issues/" + strconv.Itoa(number)
}

func (s *server) CreateIssue(ctx context.Context, req *trackerv1.CreateIssueRequest) (*trackerv1.CreateIssueResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CreateIssueResponse{Error: badRequest(err.Error())}, nil
	}
	d, err := s.plan(ctx, t, req.GetIssue())
	if err != nil {
		return &trackerv1.CreateIssueResponse{Error: callError(err, !strings.EqualFold(d.repo, t.repo))}, nil
	}
	var made issue
	if err := s.gh.do(ctx, t, http.MethodPost, "/repos/"+d.repo+"/issues", d.fields, &made); err != nil {
		return &trackerv1.CreateIssueResponse{Error: callError(err, !strings.EqualFold(d.repo, t.repo))}, nil
	}
	if made.Number == 0 {
		return &trackerv1.CreateIssueResponse{Error: &trackerv1.TrackerCallError{Message: "github gave the issue no number"}}, nil
	}
	return &trackerv1.CreateIssueResponse{TicketId: ref(d.repo, made.Number), TicketUrl: made.HTMLURL}, nil
}

// FindIssueByLabel looks for a ticket whose answer was lost. The newest issues of each repository are read first, because a search of GitHub
// knows an issue later than the list does. The list needs some seconds too: Rampart tries again after a minute at the soonest. An older ticket
// is found by the search.
func (s *server) FindIssueByLabel(ctx context.Context, req *trackerv1.FindIssueByLabelRequest) (*trackerv1.FindIssueByLabelResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.FindIssueByLabelResponse{Error: badRequest(err.Error())}, nil
	}
	label := strings.TrimSpace(req.GetLabel())
	if !idLabel.MatchString(label) {
		return &trackerv1.FindIssueByLabelResponse{Error: badRequest("the label of a ticket has letters, digits and - only")}, nil
	}
	found := func(repo string, i issue) (*trackerv1.FindIssueByLabelResponse, error) {
		if _, now, ok := strings.Cut(i.RepoURL, "/repos/"); ok && validRepo(now) {
			repo = now
		}
		return &trackerv1.FindIssueByLabelResponse{Found: true, TicketId: ref(repo, i.Number), TicketUrl: i.HTMLURL}, nil
	}
	repos := t.used(req.GetPlaces())
	for _, repo := range repos {
		var newest []issue
		err := s.gh.do(ctx, t, http.MethodGet, "/repos/"+repo+"/issues?state=all&sort=created&direction=desc&per_page=100", nil, &newest)
		if repo != t.repo && slices.Contains([]int{http.StatusNotFound, http.StatusGone, http.StatusForbidden}, statusOf(err)) && callError(err, true).RetryAfterSeconds == 0 {
			continue // a repository that is gone, or has no issues, holds no ticket
		}
		if err != nil {
			return &trackerv1.FindIssueByLabelResponse{Error: callError(err, false)}, nil
		}
		for _, i := range newest {
			if i.PullRequest == nil && marked(i.Body, label) {
				return found(repo, i)
			}
		}
	}
	owners := []string{}
	for _, repo := range repos {
		if o, _, _ := strings.Cut(repo, "/"); !slices.ContainsFunc(owners, func(x string) bool { return strings.EqualFold(x, o) }) {
			owners = append(owners, o)
		}
	}
	for _, o := range owners {
		var res struct {
			Items []issue `json:"items"`
		}
		q := url.Values{"q": {fmt.Sprintf(`"%s" in:body is:issue user:%s`, label, o)}, "per_page": {"20"}}
		err := s.gh.do(ctx, t, http.MethodGet, "/search/issues?"+q.Encode(), nil, &res)
		if statusOf(err) == http.StatusUnprocessableEntity {
			continue // nothing of this owner can be searched with this token
		}
		if err != nil {
			return &trackerv1.FindIssueByLabelResponse{Error: callError(err, false)}, nil
		}
		for _, i := range res.Items {
			_, name, ok := strings.Cut(i.RepoURL, "/repos/")
			if ok && marked(i.Body, label) && slices.ContainsFunc(repos, func(r string) bool { return strings.EqualFold(r, name) }) {
				return found(name, i)
			}
		}
	}
	return &trackerv1.FindIssueByLabelResponse{}, nil
}

// used are the repositories of this connection: its own first, then what was chosen for teams and applications.
func (t *target) used(places []string) []string {
	out := []string{t.repo}
	for _, p := range places {
		if p = t.full(p); validRepo(p) && !slices.ContainsFunc(out, func(r string) bool { return strings.EqualFold(r, p) }) {
			out = append(out, p)
		}
	}
	return out
}

// full completes the name of a repository with the owner of the connection.
func (t *target) full(name string) string {
	name = strings.TrimSpace(name)
	if name != "" && !strings.Contains(name, "/") {
		owner, _, _ := strings.Cut(t.repo, "/")
		return owner + "/" + name
	}
	return name
}

func (s *server) Comment(ctx context.Context, req *trackerv1.CommentRequest) (*trackerv1.CommentResponse, error) {
	return &trackerv1.CommentResponse{Error: s.onTicket(ctx, req.GetTarget(), req.GetTicketRef(), http.MethodPost, "/comments", map[string]any{"body": quiet(cut(req.GetBody(), maxBody))})}, nil
}

func (s *server) Close(ctx context.Context, req *trackerv1.CloseRequest) (*trackerv1.CloseResponse, error) {
	return &trackerv1.CloseResponse{Error: s.onTicket(ctx, req.GetTarget(), req.GetTicketRef(), http.MethodPatch, "", map[string]any{"state": "closed", "state_reason": "completed"})}, nil
}

func (s *server) Reopen(ctx context.Context, req *trackerv1.ReopenRequest) (*trackerv1.ReopenResponse, error) {
	return &trackerv1.ReopenResponse{Error: s.onTicket(ctx, req.GetTarget(), req.GetTicketRef(), http.MethodPatch, "", map[string]any{"state": "open", "state_reason": "reopened"})}, nil
}

func (s *server) onTicket(ctx context.Context, tc *trackerv1.TargetContext, ticket, method, sub string, body any) *trackerv1.TrackerCallError {
	t, err := parseTarget(tc)
	if err != nil {
		return badRequest(err.Error())
	}
	repo, n, err := parseRef(t, ticket)
	if err != nil {
		e := badRequest(err.Error())
		e.Scope = "ticket"
		return e
	}
	if err := s.gh.do(ctx, t, method, issuePath(repo, n)+sub, body, nil); err != nil {
		return callError(err, !strings.EqualFold(repo, t.repo))
	}
	return nil
}

const pollAtOnce = 6

// PollStates reads each ticket. One that is gone is "missing"; an error about the connection ends it, with what was read until then.
func (s *server) PollStates(ctx context.Context, req *trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
	t, err := parseTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.PollStatesResponse{Error: badRequest(err.Error())}, nil
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	states := make([]*trackerv1.PolledTicketState, len(req.GetTicketRefs()))
	var (
		wg    sync.WaitGroup
		once  sync.Once
		first *trackerv1.TrackerCallError
		slots = make(chan struct{}, pollAtOnce)
	)
	for n, r := range req.GetTicketRefs() {
		slots <- struct{}{}
		if ctx.Err() != nil {
			<-slots
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			st, err := s.state(ctx, t, r)
			if err != nil {
				once.Do(func() { first = callError(err, false); stop() })
				return
			}
			states[n] = st
		})
	}
	wg.Wait()
	return &trackerv1.PollStatesResponse{States: slices.DeleteFunc(states, func(p *trackerv1.PolledTicketState) bool { return p == nil }), Error: first}, nil
}

func (s *server) state(ctx context.Context, t *target, ticket string) (*trackerv1.PolledTicketState, error) {
	missing := &trackerv1.PolledTicketState{TicketRef: ticket, Missing: true}
	repo, n, err := parseRef(t, ticket)
	if err != nil {
		return missing, nil
	}
	var i issue
	err = s.gh.do(ctx, t, http.MethodGet, issuePath(repo, n), nil, &i)
	if c := statusOf(err); c == http.StatusNotFound || c == http.StatusGone {
		return missing, nil
	}
	if err != nil {
		return nil, err
	}
	out := &trackerv1.PolledTicketState{TicketRef: ticket, ExternalStatus: i.status(), Closed: i.State == "closed", UpdatedAtRfc3339: i.UpdatedAt, Category: "todo", TicketUrl: i.HTMLURL}
	if i.ID != 0 {
		out.PlatformId = strconv.FormatInt(i.ID, 10)
	}
	if out.Closed {
		out.Category, out.Resolution, out.Reason, out.ClosedByName = "done", i.StateReason, t.reason(i), i.ClosedBy.Login
	}
	var who []string
	for _, a := range i.Assignees {
		who = append(who, a.Login)
	}
	out.AssigneeName = strings.Join(who, ", ")
	// GitHub answered for another address: the issue was moved, or its repository was renamed.
	if _, now, found := strings.Cut(i.RepoURL, "/repos/"); found && validRepo(now) && i.Number > 0 && !strings.EqualFold(ref(now, i.Number), ref(repo, n)) {
		out.CurrentRef = ref(now, i.Number)
	}
	return out, nil
}

// ParseWebhook reads a message of GitHub. Without a secret nothing proves where it comes from, so it is refused.
func (s *server) ParseWebhook(_ context.Context, req *trackerv1.ParseWebhookRequest) (*trackerv1.ParseWebhookResponse, error) {
	secret, h, raw := req.GetWebhookSecret(), req.GetHeaders(), req.GetBody()
	if secret == "" {
		return &trackerv1.ParseWebhookResponse{RejectReason: "the webhook has no secret in Rampart, so nothing proves that GitHub sent this"}, nil
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(raw)
	if !hmac.Equal([]byte(h["x-hub-signature-256"]), []byte("sha256="+hex.EncodeToString(mac.Sum(nil)))) {
		return &trackerv1.ParseWebhookResponse{RejectReason: "the signature is missing or wrong"}, nil
	}
	out := &trackerv1.ParseWebhookResponse{Verified: true, DeliveryId: h["x-github-delivery"], EventAction: "ignored"}
	if strings.HasPrefix(h["content-type"], "application/x-www-form-urlencoded") { // what GitHub sends unless told otherwise
		form, err := url.ParseQuery(string(raw))
		if err != nil {
			return out, nil
		}
		raw = []byte(form.Get("payload"))
	}
	var p struct {
		Action     string `json:"action"`
		Issue      issue  `json:"issue"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		Comment struct {
			Body string `json:"body"`
		} `json:"comment"`
		Sender struct {
			Login string `json:"login"`
		} `json:"sender"`
	}
	if json.Unmarshal(raw, &p) != nil || p.Issue.Number == 0 || p.Issue.PullRequest != nil || !validRepo(p.Repository.FullName) {
		return out, nil
	}
	switch event := h["x-github-event"]; {
	case event == "issues" && (p.Action == "closed" || p.Action == "reopened"):
		out.EventAction, out.Resolution = p.Action, p.Issue.StateReason
	case event == "issue_comment" && p.Action == "created":
		out.EventAction, out.Comment = "commented", cut(p.Comment.Body, 4000)
	case event == "issues" && (slices.Contains([]string{"assigned", "unassigned", "transferred", "deleted"}, p.Action) || p.Issue.State == "closed" && (p.Action == "labeled" || p.Action == "unlabeled")):
		// Nothing to do by itself, and Rampart reads the issue again: who has it, where it is, and, by its labels, why it is closed.
	default:
		return out, nil
	}
	out.ExternalRef, out.ActorId = ref(p.Repository.FullName, p.Issue.Number), p.Sender.Login
	return out, nil
}

const (
	maxTitle = 256
	maxBody  = 60000 // GitHub takes 65536 characters
)

var (
	idLabel    = regexp.MustCompile(`^[A-Za-z0-9-]{1,50}$`)
	ticketLine = regexp.MustCompile("`rampart-[A-Za-z0-9-]+`")
	mention    = regexp.MustCompile(`(^|[^A-Za-z0-9])@([A-Za-z0-9])`)
)

// quiet breaks every @name in a text that comes from a scanner: GitHub would write to a stranger who has that name.
func quiet(s string) string { return mention.ReplaceAllString(s, "$1@\u200b$2") }

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// mark is the line by which a ticket is found again. It is in the text and not a label: a label for each ticket would fill the repository's list.
func mark(label string) string {
	return "Opened by [Rampart](https://github.com/taha2samy-3/Rampart). It finds the ticket by this line: `" + label + "`"
}

func marked(body, label string) bool { return strings.Contains(body, "`"+label+"`") }
