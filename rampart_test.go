//go:build live

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// Rampart, this container and the real GitHub work together here, as at a customer. scripts/rampart.sh started Rampart. GitHub cannot reach the
// machine of CI, so this sends the webhook that GitHub would: the issue as GitHub gives it, with the signature. Rampart reads an open ticket every
// 15 minutes, so what a person does and is seen within three came by it.

const (
	rampartAt  = "http://127.0.0.1:26080"
	hookSecret = "a secret for the hooks"
	soonEnough = 4 * time.Minute // a pass of the operator and two of the tickets, each every minute
)

type rampart struct {
	t    *testing.T
	http *http.Client
	csrf string
}

func (r *rampart) send(method, path, kind string, body io.Reader) (int, []byte) {
	r.t.Helper()
	req, err := http.NewRequestWithContext(soon(r.t), method, rampartAt+path, body)
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("Content-Type", kind)
	req.Header.Set("X-CSRF-Token", r.csrf)
	resp, err := r.http.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, got
}

func (r *rampart) do(method, path, kind string, body io.Reader, out any) {
	r.t.Helper()
	code, got := r.send(method, path, kind, body)
	if code >= 300 {
		r.t.Fatalf("%s %s: %d %s", method, path, code, cut(string(got), 600))
	}
	if out != nil {
		if err := json.Unmarshal(got, out); err != nil {
			r.t.Fatalf("%s %s: %v: %s", method, path, err, cut(string(got), 600))
		}
	}
}

// post presses a button of the page. It gives what Rampart answers, whatever that is.
func (r *rampart) post(path string, body any) (int, string) {
	r.t.Helper()
	raw, _ := json.Marshal(body)
	code, got := r.send("POST", path, "application/json", bytes.NewReader(raw))
	return code, string(got)
}

func (r *rampart) get(path string, out any) {
	r.t.Helper()
	r.do("GET", path, "application/json", nil, out)
}

func signIn(t *testing.T) *rampart {
	t.Helper()
	password, err := os.ReadFile(os.Getenv("RAMPART_PASSWORD_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	r := &rampart{t: t, http: &http.Client{Jar: jar}}
	in, _ := json.Marshal(map[string]string{"username": "admin", "password": string(password)})
	r.do("POST", "/auth/local/login", "application/json", bytes.NewReader(in), nil)
	var s struct {
		CSRF string `json:"csrfToken"`
	}
	r.get("/auth/session", &s)
	r.csrf = s.CSRF
	return r
}

// scan uploads a report of the shop that has these faults and no others.
func (r *rampart) scan(faults ...string) {
	r.t.Helper()
	rules, results := []any{}, []any{}
	for _, f := range faults {
		rules = append(rules, map[string]any{"id": f, "shortDescription": map[string]string{"text": f}, "properties": map[string]string{"security-severity": "9.8"}})
		results = append(results, map[string]any{"ruleId": f, "level": "error", "message": map[string]string{"text": f},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": "src/" + f + ".go"}, "region": map[string]any{"startLine": 7, "snippet": map[string]string{"text": f}}}}}})
	}
	report, _ := json.Marshal(map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "semgrep", "rules": rules}}, "results": results}}})
	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	part, _ := w.CreateFormFile("file", "scan.sarif")
	_, _ = part.Write(report)
	for k, v := range map[string]string{"application": "shop", "repository": "https://git.example.com/acme/shop", "branch": "main", "format": "sarif"} {
		_ = w.WriteField(k, v)
	}
	_ = w.Close()
	r.do("POST", "/ingest/v1/reports", w.FormDataContentType(), &form, nil)
}

type itsFinding struct {
	ID, Title, State string
}

func (r *rampart) findings() map[string]itsFinding {
	r.t.Helper()
	var page struct {
		Items []struct{ Finding itsFinding }
	}
	r.get("/api/v1/findings?limit=50", &page)
	out := map[string]itsFinding{}
	for _, i := range page.Items {
		out[i.Finding.Title] = i.Finding
	}
	return out
}

type itsTicket struct {
	ID         string `json:"id"`
	Ref        string `json:"external_ref"`
	URL        string `json:"url"`
	State      string `json:"state"`
	Seen       string `json:"seen"`
	SeenReason string `json:"seen_reason"`
	SeenBy     string `json:"seen_by"`
	Assignee   string `json:"assignee"`
	Answer     string `json:"answer"`
}

// ticket gives the ticket of a finding, and an empty one while it has none. Two are one too many.
func (r *rampart) ticket(title string) itsTicket {
	r.t.Helper()
	f, there := r.findings()[title]
	if !there {
		return itsTicket{}
	}
	var got struct{ Tickets []itsTicket }
	r.get("/api/v1/findings/"+f.ID+"/tickets", &got)
	if len(got.Tickets) > 1 {
		r.t.Fatalf("%s has %d tickets: %+v", title, len(got.Tickets), got.Tickets)
	}
	if len(got.Tickets) == 0 {
		return itsTicket{}
	}
	return got.Tickets[0]
}

type itsState struct {
	Active bool
	Before int
	Health struct{ State string }
	Hook   string `json:"last_hook_at"`
}

// tracker gives how the connection does, and the path of its webhook.
func (r *rampart) tracker() (itsState, string) {
	r.t.Helper()
	var got struct {
		Items []struct {
			Name   string
			Status struct{ WebhookURL string }
		}
		States []struct {
			Connector string
			itsState
		}
	}
	r.get("/api/v1/ticket-trackers", &got)
	var s itsState
	for _, x := range got.States {
		if x.Connector == "github" {
			s = x.itsState
		}
	}
	for _, x := range got.Items {
		if x.Name == "github" {
			return s, x.Status.WebhookURL
		}
	}
	return s, ""
}

// member puts a person into the tenant, who would otherwise come by signing in at the company.
func member(t *testing.T, email string) {
	t.Helper()
	sql := fmt.Sprintf(`WITH u AS (INSERT INTO app_user (id, issuer, subject, email, display_name) VALUES (gen_random_uuid(), 'test', '%[1]s', '%[1]s', '%[1]s') RETURNING id)
		INSERT INTO tenant_member (tenant_id, user_id, role) SELECT t.id, u.id, 'triager' FROM tenant t, u`, email)
	c := exec.CommandContext(soon(t), "docker", "exec", "-i", "rampart-db", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", "25432", "-U", "rampart_owner", "-d", "rampart")
	c.Stdin = strings.NewReader(sql)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// apply gives the kind cluster of scripts/rampart.sh a resource, and no other cluster.
func apply(t *testing.T, resource map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(resource)
	c := exec.CommandContext(soon(t), "kubectl", "--context", "kind-rampart", "-n", "acme", "apply", "-f", "-")
	c.Stdin = bytes.NewReader(raw)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func secret(t *testing.T, token string) {
	t.Helper()
	apply(t, map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]string{"name": "github"}, "stringData": map[string]string{"token": token, "webhook": hookSecret}})
}

// onGitHub is a call that a person makes, or a look that nobody but the test takes.
func onGitHub(t *testing.T, method, path string, body, out any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(soon(t), method, "https://api.github.com"+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("LIVE_TOKEN"))
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, cut(string(got), 400))
	}
	if out != nil {
		if err := json.Unmarshal(got, out); err != nil {
			t.Fatal(err)
		}
	}
}

func pathOf(ref string) string {
	repo, n, _ := strings.Cut(ref, "#")
	return "/repos/" + repo + "/issues/" + n
}

func theIssue(t *testing.T, ref string) (i issue) {
	t.Helper()
	onGitHub(t, "GET", pathOf(ref), nil, &i)
	return i
}

// closeByHand closes an issue as a person does, and tells Rampart what GitHub would.
func closeByHand(t *testing.T, hook, ref, reason string) {
	t.Helper()
	var i map[string]any
	onGitHub(t, "PATCH", pathOf(ref), map[string]string{"state": "closed", "state_reason": reason}, &i)
	repo, _, _ := strings.Cut(ref, "#")
	raw, _ := json.Marshal(map[string]any{"action": "closed", "issue": i, "repository": map[string]string{"full_name": repo}, "sender": map[string]string{"login": "somebody"}})
	send := func(key string) int {
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write(raw)
		req, err := http.NewRequestWithContext(soon(t), "POST", hook, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"Content-Type": "application/json", "X-GitHub-Event": "issues", "X-GitHub-Delivery": ref + reason, "X-Hub-Signature-256": "sha256=" + hex.EncodeToString(mac.Sum(nil))} {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := send("a guess"); code != http.StatusUnauthorized {
		t.Errorf("a webhook of somebody else is answered with %d", code)
	}
	if code := send(hookSecret); code != http.StatusAccepted {
		t.Fatalf("the webhook is answered with %d", code)
	}
}

func TestRampartWithGitHub(t *testing.T) {
	repo, began := os.Getenv("LIVE_REPO"), time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	r := signIn(t)
	// The issues are public and stay in the list, so their titles say what they are.
	name := func(s string) string { return "Test of CI with Rampart, " + s }
	old, known, fixedLater, accepted, saidDone := name("older than the connection"), name("known on GitHub"), name("fixed later"), name("not planned"), name("called done too early")

	r.scan(old, known)
	until(t, "the first report is read", 2*time.Minute, func() bool { return r.findings()[known].State == "open" })
	secret(t, os.Getenv("LIVE_TOKEN"))
	apply(t, map[string]any{"apiVersion": "rampart.aspm.dev/v1alpha1", "kind": "TicketTracker", "metadata": map[string]string{"name": "github"}, "spec": map[string]any{
		"enabled": true, "trackerRef": map[string]string{"scope": "cluster", "name": "container"}, "config": map[string]any{"repository": repo, "allowPublic": true},
		"credentialsSecretRef": map[string]string{"name": "github", "key": "token"}, "webhookSecretRef": map[string]string{"name": "github", "key": "webhook"},
		"ticketing": map[string]any{"onCritical": true, "minBand": "high"}, "twoWaySync": map[string]bool{"enabled": true}}})
	var hook string
	until(t, "Rampart uses the tracker", soonEnough, func() bool {
		var s itsState
		s, hook = r.tracker()
		return s.Active && s.Health.State == "working" && hook != ""
	})
	if !strings.HasPrefix(hook, "http") {
		hook = rampartAt + hook
	}

	// What this opened is found by the line that Rampart writes, also after a failure in the middle.
	mine := func() (out []issue) {
		ids := r.findings()
		var all []issue
		onGitHub(t, "GET", "/repos/"+repo+"/issues?state=all&per_page=100&labels=rampart&since="+began, nil, &all)
		for _, i := range all {
			for _, f := range ids {
				if marked(i.Body, "rampart-f-"+strings.ReplaceAll(f.ID, "-", "")) {
					out = append(out, i)
				}
			}
		}
		return out
	}
	t.Cleanup(func() {
		shut := func(x string) {
			if x != "" && theIssue(t, x).State != "closed" {
				onGitHub(t, "PATCH", pathOf(x), map[string]string{"state": "closed", "state_reason": "completed"}, nil)
			}
		}
		for _, i := range mine() {
			shut(ref(repo, i.Number))
		}
		for f := range r.findings() { // GitHub's list may not have the newest one yet
			shut(r.ticket(f).Ref)
		}
	})

	r.scan(old, known, fixedLater, accepted, saidDone)
	refs := map[string]string{}
	for _, f := range []string{fixedLater, accepted, saidDone} {
		until(t, f+": it has a ticket", soonEnough, func() bool { refs[f] = r.ticket(f).Ref; return refs[f] != "" })
		i := theIssue(t, refs[f])
		if i.State != "open" || !strings.Contains(i.Title, f) || !strings.Contains(i.Body, rampartAt) || !i.has("rampart") {
			t.Errorf("the issue of %s: %+v", f, i)
		}
		if tk := r.ticket(f); tk.URL != i.HTMLURL {
			t.Errorf("the page of the finding links to %q, and the issue is at %q", tk.URL, i.HTMLURL)
		}
	}
	t.Logf("tickets %v", refs)
	if tk := r.ticket(old); tk.Ref != "" {
		t.Errorf("the old finding has %+v", tk)
	}

	// A person works on tickets in Rampart: asks for one, links one that is there, comments on it and gives it away.
	ids := func(titles ...string) (out []string) {
		all := r.findings()
		for _, x := range titles {
			out = append(out, all[x].ID)
		}
		return out
	}
	if code, got := r.post("/api/v1/tickets", map[string]any{"ids": ids(old, saidDone)}); code != 202 || !strings.Contains(got, `"asked":1`) || !strings.Contains(got, `"has_ticket":1`) {
		t.Errorf("asked for tickets: %d %s", code, got)
	}
	until(t, "the old finding has the ticket that was asked for", soonEnough, func() bool { return r.ticket(old).Ref != "" })

	link := func(text string) (int, string) {
		return r.post("/api/v1/tickets/link", map[string]any{"ticket": text, "ids": ids(known, saidDone)})
	}
	for _, text := range []string{"octocat/Hello-World#1", "https://github.com/octocat/Hello-World/issues/1"} {
		if code, got := link(text); code != 404 || !strings.Contains(got, "octocat/Hello-World is not a repository of this connection") {
			t.Errorf("%s, of another repository: %d %s", text, code, got)
		}
	}
	if code, got := link("#99999999"); code != 404 {
		t.Errorf("an issue that is not there: %d %s", code, got)
	}
	var byHand issue
	onGitHub(t, "POST", "/repos/"+repo+"/issues", map[string]string{"title": name("opened by a person"), "body": "Opened by the live test of this repository, and closed by it. Nothing is wrong."}, &byHand)
	refs[known] = ref(repo, byHand.Number)
	t.Cleanup(func() {
		onGitHub(t, "PATCH", pathOf(refs[known]), map[string]string{"state": "closed", "state_reason": "completed"}, nil)
	})
	if code, got := link(byHand.HTMLURL); code != 200 || !strings.Contains(got, `"linked":1`) || !strings.Contains(got, `"has_ticket":1`) || !strings.Contains(got, "opened by a person") || strings.Contains(got, "not_told") {
		t.Errorf("linked: %d %s", code, got)
	}
	tk := r.ticket(known)
	if !strings.EqualFold(tk.Ref, refs[known]) || tk.URL != byHand.HTMLURL {
		t.Fatalf("the finding has %+v, and not %s", tk, refs[known])
	}
	if code, got := r.post("/api/v1/tickets/"+tk.ID+"/comment", map[string]string{"text": "Is anybody on it?"}); code != 204 {
		t.Errorf("comment: %d %s", code, got)
	}
	var said []struct{ Body string }
	onGitHub(t, "GET", pathOf(refs[known])+"/comments", nil, &said)
	for _, want := range []string{"linked in Rampart", "Is anybody on it?"} {
		if !slices.ContainsFunc(said, func(c struct{ Body string }) bool { return strings.Contains(c.Body, want) }) {
			t.Errorf("no comment on GitHub says %q: %+v", want, said)
		}
	}
	// Nobody real is assigned: GitHub would write to them at each run.
	member(t, "not-on-github@example.com")
	if code, got := r.post("/api/v1/tickets/"+tk.ID+"/assign", map[string]string{"email": "not-on-github@example.com"}); code != 422 || !strings.Contains(got, "No account was found for not-on-github@example.com") {
		t.Errorf("somebody without an account: %d %s", code, got)
	}
	if code, got := r.post("/api/v1/tickets/"+tk.ID+"/assign", map[string]string{"email": ""}); code != 200 {
		t.Errorf("given to nobody: %d %s", code, got)
	}

	closeByHand(t, hook, refs[accepted], "not_planned")
	if s, _ := r.tracker(); s.Hook == "" {
		t.Error("the page does not say that a webhook came")
	}
	until(t, "the risk is accepted", soonEnough, func() bool { return r.findings()[accepted].State == "risk_accepted" })
	if tk := r.ticket(accepted); tk.Answer != "requested" || tk.Seen != "done" || tk.SeenReason != "wont_do" || tk.SeenBy == "" {
		t.Errorf("the ticket that was closed as not planned: %+v", tk)
	}

	closeByHand(t, hook, refs[saidDone], "completed")
	until(t, "Rampart waits for a scan", soonEnough, func() bool { return r.ticket(saidDone).Answer == "waiting" })
	r.scan(old, accepted, saidDone) // fixedLater and known are gone, saidDone is not
	until(t, "the issue of the fault that is gone is closed", soonEnough, func() bool { return theIssue(t, refs[fixedLater]).State == "closed" })
	until(t, "the issue that a person linked is closed", soonEnough, func() bool { return theIssue(t, refs[known]).State == "closed" })
	until(t, "the issue that was called done is open again", soonEnough, func() bool { return theIssue(t, refs[saidDone]).State == "open" })
	var comments []struct{ Body string }
	onGitHub(t, "GET", pathOf(refs[saidDone])+"/comments", nil, &comments)
	if !slices.ContainsFunc(comments, func(c struct{ Body string }) bool { return strings.Contains(c.Body, "still reports") }) {
		t.Errorf("GitHub does not say why it is open again: %+v", comments)
	}
	if theIssue(t, refs[accepted]).State != "closed" {
		t.Error("the issue of the accepted risk was opened again")
	}

	r.scan(old, accepted, saidDone, fixedLater)
	until(t, "the issue of the fault that came back is open again", soonEnough, func() bool { return theIssue(t, refs[fixedLater]).State == "open" })

	// The operator reads a Secret every minute, so the first tickets after the change may still be opened with the old token.
	secret(t, "not-a-token")
	faults, waits := []string{old, accepted, saidDone, fixedLater}, ""
	works := func() bool { s, _ := r.tracker(); return s.Health.State == "working" }
	for n := 1; works(); n++ {
		if n > 5 {
			t.Fatal("Rampart does not notice the wrong token")
		}
		waits = name(fmt.Sprintf("during a wrong token, %d", n))
		faults = append(faults, waits)
		r.scan(faults...)
		until(t, waits+": it has a ticket, or the token is refused", soonEnough, func() bool { return r.ticket(waits).Ref != "" || !works() })
	}
	if waits == "" || r.ticket(waits).Ref != "" {
		t.Fatalf("%q got %+v with a wrong token", waits, r.ticket(waits))
	}
	secret(t, os.Getenv("LIVE_TOKEN"))
	until(t, "the ticket that waited is opened with the right token", 2*soonEnough, func() bool { return r.ticket(waits).Ref != "" })
	if !works() {
		t.Error("the tracker does not work after the right token")
	}
	// The last issue is seconds old, and GitHub's list learns of it a moment later. One too many never goes away.
	got := 0
	for range 20 {
		if got = len(mine()); got >= len(faults) {
			break
		}
		time.Sleep(3 * time.Second)
	}
	if got != len(faults) {
		t.Errorf("GitHub has %d issues for %d findings", got, len(faults))
	}
	for f, x := range r.findings() {
		t.Logf("%s: %s, ticket %+v", f, x.State, r.ticket(f))
	}
}
