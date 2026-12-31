package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	trackerv1 "github.com/rampart-aspm/github-tracker/api/tracker/v1"
)

// config is what the container itself is told. Everything about GitHub comes with each call, from the TicketTracker of the tenant.
type config struct {
	Listen      string // TRACKER_LISTEN, the gRPC address
	TLSCertFile string // TLS_CERT_FILE and TLS_KEY_FILE serve gRPC over TLS
	TLSKeyFile  string
}

func loadConfig(getenv func(string) string) (config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	c := config{Listen: strings.TrimSpace(getenv("TRACKER_LISTEN")), TLSCertFile: strings.TrimSpace(getenv("TLS_CERT_FILE")), TLSKeyFile: strings.TrimSpace(getenv("TLS_KEY_FILE"))}
	if c.Listen == "" {
		c.Listen = ":50051"
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return c, errors.New("TLS_CERT_FILE and TLS_KEY_FILE go together")
	}
	return c, nil
}

// settings are spec.config of the TicketTracker.
type settings struct {
	Repository  string   `json:"repository"` // owner/name
	Owner       string   `json:"owner"`      // the older way to write it
	Repo        string   `json:"repo"`
	APIBaseURL  string   `json:"apiBaseUrl"`
	AllowPublic bool     `json:"allowPublic"`
	Labels      []string `json:"labels"`
	Type        string   `json:"type"`      // of every issue, by its name
	Milestone   int      `json:"milestone"` // of every issue, by its number
	// CloseReasons says what a label means on an issue that is closed: "accepted": "wont_do".
	CloseReasons   map[string]string `json:"closeReasons"`
	AppID          json.Number       `json:"appId"`
	InstallationID json.Number       `json:"installationId"`
}

// target is one tenant's GitHub: where its tickets go and how it signs in.
type target struct {
	api         string
	repo        string // the repository of the connection, as owner/name
	allowPublic bool
	labels      []string
	kind        string
	milestone   int
	reasons     map[string]string // the name of a label, in small letters → why
	token       string
	app         *app
}

var (
	repoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	digits   = regexp.MustCompile(`^[0-9]{1,18}$`)
)

func validRepo(s string) bool {
	return repoName.MatchString(s) && !strings.HasSuffix(s, "/.") && !strings.HasSuffix(s, "/..")
}

// parseTarget reads what Rampart sends with every call, and says what is wrong with it in words for the person who wrote it.
func parseTarget(t *trackerv1.TargetContext) (*target, error) {
	var s settings
	if raw := t.GetConfigJson(); len(raw) > 0 {
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("spec.config cannot be read: %w", err)
		}
	}
	out := &target{repo: strings.TrimSpace(s.Repository), allowPublic: s.AllowPublic, kind: strings.TrimSpace(s.Type), milestone: s.Milestone, api: strings.TrimRight(strings.TrimSpace(s.APIBaseURL), "/")}
	if out.repo == "" && s.Owner != "" && s.Repo != "" {
		out.repo = strings.TrimSpace(s.Owner) + "/" + strings.TrimSpace(s.Repo)
	}
	if !validRepo(out.repo) {
		return nil, errors.New("spec.config.repository is required, as owner/name")
	}
	if out.api == "" {
		out.api = "https://api.github.com"
	}
	if u, err := url.Parse(out.api); err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "127.0.0.1") {
		return nil, errors.New("spec.config.apiBaseUrl must be the https address of the API, as https://github.example.com/api/v3")
	}
	for _, l := range s.Labels {
		if l = strings.TrimSpace(l); l != "" && len([]rune(l)) <= 50 {
			out.labels = append(out.labels, l)
		}
	}
	out.reasons = map[string]string{}
	for label, why := range s.CloseReasons {
		if !slices.Contains(reasons, why) {
			return nil, fmt.Errorf("spec.config.closeReasons: %q is %q, and it can be %s", label, why, strings.Join(reasons, ", "))
		}
		out.reasons[plainLabel(label)] = why
	}
	for _, name := range []string{"token", "credentials"} {
		if out.token == "" {
			out.token = strings.TrimSpace(t.GetSecrets()[name])
		}
	}
	id, key := s.AppID.String(), t.GetSecrets()["privateKey"]
	switch {
	case id != "" && key != "":
		if !digits.MatchString(id) || s.InstallationID != "" && !digits.MatchString(s.InstallationID.String()) {
			return nil, errors.New("spec.config.appId and installationId are numbers")
		}
		k, err := parseKey(key)
		if err != nil {
			return nil, err
		}
		out.app = &app{id: id, installation: s.InstallationID.String(), key: k}
		out.token = ""
	case id != "" || key != "":
		return nil, errors.New("a GitHub App needs both spec.config.appId and the secret privateKey")
	case out.token == "":
		return nil, errors.New("a token is required (credentialsSecretRef), or a GitHub App (spec.config.appId and the secret privateKey)")
	}
	return out, nil
}
