package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

const (
	apiVersion   = "2022-11-28"
	maxAnswer    = 8 << 20
	keepAnswers  = time.Minute // what a person is about to choose from
	maxKept      = 2000
	maxRedirects = 3
)

// client talks to GitHub. It keeps two things in memory and nothing else: tokens of GitHub Apps until they end, and lists for a minute.
type client struct {
	http   *http.Client
	now    func() time.Time
	mu     sync.Mutex
	tokens map[string]appToken
	kept   map[string]keptAnswer
}

type keptAnswer struct {
	body  []byte
	until time.Time
}

type appToken struct {
	value string
	until time.Time
}

func newClient() *client {
	return &client{
		// Redirects are followed below. Go would turn the PATCH that closes a moved issue into a GET, which succeeds and closes nothing.
		http: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:  time.Now, tokens: map[string]appToken{}, kept: map[string]keptAnswer{},
	}
}

// apiError is an answer of GitHub that is not a success.
type apiError struct {
	status int
	msg    string
	wait   int // seconds, when GitHub asks to come back later
}

func (e *apiError) Error() string { return e.msg }

func statusOf(err error) int {
	var e *apiError
	if errors.As(err, &e) {
		return e.status
	}
	return 0
}

// callError says to Rampart what went wrong, and whether it is about the whole connection or about this ticket only.
func callError(err error, ofTicket bool) *trackerv1.TrackerCallError {
	var e *apiError
	if !errors.As(err, &e) {
		return &trackerv1.TrackerCallError{Message: err.Error()} // no answer: tried again
	}
	out := &trackerv1.TrackerCallError{HttpStatus: int32(e.status), Message: e.msg, RetryAfterSeconds: int32(e.wait)}
	if e.wait > 0 {
		out.HttpStatus, out.Scope = http.StatusTooManyRequests, "tracker"
		return out
	}
	out.Fatal = e.status >= 400 && e.status < 500 && e.status != http.StatusRequestTimeout && e.status != http.StatusTooManyRequests
	switch {
	case e.status == http.StatusUnauthorized:
		out.Scope = "tracker"
	case ofTicket && out.Fatal:
		out.Scope = "ticket"
	}
	return out
}

func badRequest(msg string) *trackerv1.TrackerCallError {
	return &trackerv1.TrackerCallError{HttpStatus: http.StatusBadRequest, Fatal: true, Message: msg}
}

// do sends one request and reads the answer into out.
func (c *client) do(ctx context.Context, t *target, method, path string, body, out any) error {
	token, err := c.tokenOf(ctx, t)
	if err != nil {
		return err
	}
	raw, err := c.send(ctx, t.api, "Bearer "+token, method, path, body)
	if err != nil || out == nil || len(raw) == 0 {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("github %s %s gave an answer that cannot be read", method, path)
	}
	return nil
}

// list is a GET whose answer is kept for a minute, for this sign-in only.
func (c *client) list(ctx context.Context, t *target, path string, out any) error {
	token, err := c.tokenOf(ctx, t)
	if err != nil {
		return err
	}
	key := signedIn(t, token) + path
	c.mu.Lock()
	k, ok := c.kept[key]
	c.mu.Unlock()
	if !ok || !c.now().Before(k.until) {
		raw, err := c.send(ctx, t.api, "Bearer "+token, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		k = keptAnswer{body: raw, until: c.now().Add(keepAnswers)}
		c.mu.Lock()
		if len(c.kept) >= maxKept {
			clear(c.kept)
		}
		c.kept[key] = k
		c.mu.Unlock()
	}
	if err := json.Unmarshal(k.body, out); err != nil {
		return fmt.Errorf("github GET %s gave an answer that cannot be read", path)
	}
	return nil
}

// signedIn names a tenant's GitHub and account, without holding the token.
func signedIn(t *target, token string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(t.api+"\x00"+token)))
}

// forget drops what was kept for this sign-in: somebody who corrected something in GitHub and tries again wants to see it.
func (c *client) forget(ctx context.Context, t *target) {
	token, err := c.tokenOf(ctx, t)
	if err != nil {
		return // the call that follows says why
	}
	mine := signedIn(t, token)
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.kept, func(k string, _ keptAnswer) bool { return strings.HasPrefix(k, mine) })
}

func (c *client) send(ctx context.Context, api, auth, method, path string, body any) ([]byte, error) {
	var sent []byte
	if body != nil {
		var err error
		if sent, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	base, err := url.Parse(api)
	if err != nil {
		return nil, err
	}
	address := api + path
	for range maxRedirects + 1 {
		req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(sent))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", auth)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", apiVersion)
		req.Header.Set("User-Agent", "rampart-github-tracker")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			// A repository that was renamed, or an issue that was moved. The token goes to the same host only.
			to, err := resp.Location()
			if err != nil || to.Scheme != base.Scheme || to.Host != base.Host {
				return nil, &apiError{status: http.StatusBadGateway, msg: "github sent the request to another address"}
			}
			address = to.String()
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return raw, nil
		}
		wait := waitSeconds(resp.StatusCode, resp.Header, raw, c.now())
		return nil, &apiError{status: resp.StatusCode, wait: wait, msg: fmt.Sprintf("github %s %s returned %d: %s", method, strings.SplitN(path, "?", 2)[0], resp.StatusCode, reason(raw))}
	}
	return nil, &apiError{status: http.StatusBadGateway, msg: "github redirects without an end"}
}

// reason is the message of an error of GitHub, with the fields it is about.
func reason(raw []byte) string {
	var e struct {
		Message string            `json:"message"`
		Errors  []json.RawMessage `json:"errors"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Message == "" {
		return "no reason was given"
	}
	msg := e.Message
	for _, x := range e.Errors {
		var f struct{ Field, Code, Message string }
		if json.Unmarshal(x, &f) == nil && (f.Field != "" || f.Message != "") {
			msg += "; " + strings.TrimSpace(f.Field+" "+f.Code+" "+f.Message)
		}
	}
	if r := []rune(msg); len(r) > 300 {
		msg = string(r[:299]) + "…"
	}
	return msg
}

// waitSeconds says how long GitHub wants to be left alone. It answers 403 or 429 for that, and 403 for a missing right as well, which is no
// reason to wait.
func waitSeconds(status int, h http.Header, body []byte, now time.Time) int {
	if status != http.StatusForbidden && status != http.StatusTooManyRequests {
		return 0
	}
	if n, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After"))); err == nil && n > 0 {
		return n
	}
	if h.Get("X-RateLimit-Remaining") == "0" {
		if at, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			return max(int(at-now.Unix()), 1)
		}
	}
	if status == http.StatusTooManyRequests || strings.Contains(strings.ToLower(reason(body)), "secondary rate limit") {
		return 60 // what GitHub asks for when it does not say
	}
	return 0
}

// app is a GitHub App: it signs in with its key and gets a token for an hour. Nothing ends after a year, and no person is behind it.
type app struct {
	id, installation string
	key              *rsa.PrivateKey
}

func parseKey(s string) (*rsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(strings.TrimSpace(s)))
	if b == nil {
		return nil, errors.New("the secret privateKey is not a PEM file")
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if rk, ok := k.(*rsa.PrivateKey); err == nil && ok {
		return rk, nil
	}
	return nil, errors.New("the secret privateKey is not an RSA key")
}

func (a *app) jwt(now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	claims, _ := json.Marshal(map[string]any{"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(9 * time.Minute).Unix(), "iss": a.id})
	head := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(head))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.key, crypto.SHA256, sum[:])
	return head + "." + enc.EncodeToString(sig), err
}

// tokenOf gives the token of the tenant, or one for its GitHub App.
func (c *client) tokenOf(ctx context.Context, t *target) (string, error) {
	if t.app == nil {
		return t.token, nil
	}
	owner := strings.SplitN(t.repo, "/", 2)[0]
	key := fmt.Sprintf("%s|%s|%s|%s|%x", t.api, t.app.id, t.app.installation, owner, sha256.Sum256(x509.MarshalPKCS1PrivateKey(t.app.key)))
	c.mu.Lock()
	k, ok := c.tokens[key]
	c.mu.Unlock()
	if ok && c.now().Add(5*time.Minute).Before(k.until) {
		return k.value, nil
	}
	jwt, err := t.app.jwt(c.now())
	if err != nil {
		return "", err
	}
	id := t.app.installation
	if id == "" {
		var found struct {
			ID int64 `json:"id"`
		}
		raw, err := c.send(ctx, t.api, "Bearer "+jwt, http.MethodGet, "/repos/"+t.repo+"/installation", nil)
		if statusOf(err) == http.StatusNotFound {
			return "", &apiError{status: http.StatusUnauthorized, msg: "the GitHub App is not installed on " + t.repo}
		}
		if err != nil {
			return "", err
		}
		if json.Unmarshal(raw, &found) != nil || found.ID == 0 {
			return "", errors.New("github did not say which installation the App has")
		}
		id = strconv.FormatInt(found.ID, 10)
	}
	raw, err := c.send(ctx, t.api, "Bearer "+jwt, http.MethodPost, "/app/installations/"+id+"/access_tokens", nil)
	if err != nil {
		return "", err
	}
	var made struct {
		Token   string    `json:"token"`
		Expires time.Time `json:"expires_at"`
	}
	if json.Unmarshal(raw, &made) != nil || made.Token == "" {
		return "", errors.New("github gave the App no token")
	}
	c.mu.Lock()
	c.tokens[key] = appToken{value: made.Token, until: made.Expires}
	c.mu.Unlock()
	return made.Token, nil
}
