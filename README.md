# GitHub tracker for Rampart

A [Rampart](https://github.com/taha2samy-3/Rampart) **ticket tracker** for GitHub: a small gRPC service that Rampart calls, and that calls GitHub. It

- opens a GitHub issue for a finding, finds it again, comments on it, closes it when the finding is closed, and opens it again when the finding comes back;
- finds an issue that somebody opened, so that a person links it to a finding, and gives an issue to a person, both from the page of the finding;
- brings its **own screen into Rampart**: who gets a ticket, in which repository, with which label, and how a ticket would look before one is opened;
- adds **GitHub Actions** to that screen: the last runs, with *Run again*, *Run the failed jobs again* and *Stop*, and the workflows, with *Start*, *Switch off* and *Switch on*.

It stores nothing. The mapping made on the screen is kept by Rampart, and the token comes with each call. This repository holds the service, its image, and the Helm chart that
installs it and tells Rampart about it.

> The screen needs a Rampart with the contract in [`api/tracker/v1/tracker.proto`](api/tracker/v1/tracker.proto) (`Describe`, `Lookup`, `Preview`, `Show`, `Act`), and linking
> and assigning need `FindTicket` and `Assign`. An older Rampart opens, comments and closes tickets, and does not show the rest.

## Install

```sh
helm install rampart-tracker-github oci://ghcr.io/rampart-aspm/charts/rampart-tracker-github --version 0.1.0 -n tools --create-namespace --set tracker.name=github
```

This creates a `ClusterExternalTracker`, for every tenant. For one tenant, install it in that tenant's namespace with `--set tracker.scope=namespace`, and write `scope: tenant` below. The
[chart's README](charts/rampart-tracker-github/README.md) has the other values.

A tenant then connects its repository:

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: TicketTracker
metadata:
  name: github
  namespace: acme
spec:
  trackerRef: {scope: cluster, name: github}
  config:
    repository: acme/security        # where tickets go when nothing else is chosen
  credentialsSecretRef: {name: github, key: token}
  ticketing:
    onCritical: true                 # open tickets by itself
    minBand: critical
```

In Rampart, **Ticketing** lists it, and **Set up** opens its screen.

## Sign in

**A GitHub App is the better way**: it belongs to no person, its tickets carry its own name, and its tokens end after an hour. Create one in the organization, install it on the
repositories that get tickets, and give Rampart its number and its key:

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: TicketTracker
metadata:
  name: github
  namespace: acme
spec:
  trackerRef: {scope: cluster, name: github}
  config:
    repository: acme/security
    appId: 123456
  secrets:
    privateKey: {name: github-app, key: private-key.pem}
```

**A token** works too: a fine-grained one for the repositories that get tickets, or a classic one with `repo`. Tickets are then written by the person whose token it is.

| Permission | For |
|---|---|
| Issues: read and write | The tickets. Without it nothing works. |
| Contents: read | Finding the account behind an e-mail address, by the commits of that address. |
| Actions: read and write | The pages *Workflow runs* and *Workflows*. Read only, and the buttons are refused. |

Labels and assignees need an account that may push. For another one GitHub leaves them out without saying so.

## Settings (`spec.config`)

| Key | |
|---|---|
| `repository` | `owner/name`. Required. (`owner` and `repo` apart are read too.) |
| `labels` | More labels for every ticket. `rampart` is always there. |
| `allowPublic` | `true` opens tickets in public repositories. Without it they are refused, because everybody could read which vulnerabilities are open. |
| `type`, `milestone` | The type (its name) and the milestone (its number) of every ticket. Both must exist in each repository that gets tickets. |
| `apiBaseUrl` | For GitHub Enterprise Server: `https://HOST/api/v3`. |
| `closeReasons` | What a label means on an issue that is closed: `{accepted: wont_do, noise: false_positive}`. The values are `fixed`, `wont_do`, `false_positive`, `not_affected`, `duplicate` and `other`. |
| `appId`, `installationId` | A GitHub App. The installation is looked up when it is left out. |

## What comes back, and the webhook

Rampart reads its open issues every 15 minutes: whether one was closed and why, opened again, moved or deleted, and who has it. Nothing has to be set up for that. With a webhook it reads an
issue within a minute after it was closed, opened again, assigned, moved or deleted:

1. Add to the `TicketTracker`: `twoWaySync: {enabled: true}` and `webhookSecretRef: {name: github, key: webhook}`, a secret of your own choice.
2. **Ticketing**, *Connections*, shows the address, which ends with `/hooks/tracker/` and an id.
3. In the repository or the organization: *Settings*, *Webhooks*. Give it the address and the secret, and the event *Issues*. GitHub must reach the address over https.

*Connections* says when the last message came, and why one was refused.

| Closed on GitHub | Rampart |
|---|---|
| as completed, or as a duplicate | waits for the next scan. When it still finds the fault, the issue is opened again |
| as not planned, or with the label `wontfix` | asks for an acceptance of the risk |
| with the label `false positive` or `not affected` | asks a person to look |

A label counts before the way in which the issue was closed, because GitHub knows only three. Labels of your own go into `closeReasons`.

## From the page of a finding

- **Link an issue**: its address, `owner/name#12`, `name#12`, or `#12` for the repository of the connection. Rampart then comments on it, closes it and opens it again as if it had opened it. So it must be in
  a repository that the connection uses, and a pull request is refused. An issue in a public repository is refused without `allowPublic`, because the comment names the finding.
- **Assign**: the account is found as below, from the e-mail address of the member. An issue goes to one person. The others who had it are taken off.
- **Comment**: it ends with the name of the member, not with the address.

## The screen

| What | How it is found |
|---|---|
| **Assignee**, from an owner's e-mail | By itself, when it is certain: GitHub links a commit with this address to one account (it does so only for an address the account has proved), or exactly one public profile shows it. Otherwise somebody chooses. |
| **Repository**, for a team or an application | Chosen. The application counts before the team, the team before `repository`. A repository with the name of the application is suggested. |
| **Label**, for a severity | Chosen. `high`, `severity: high`, `severity/high` and the like are suggested. |

An assignee who may not be assigned in the repository is left out, and the ticket names the owner in its text, unless the repository is public: an e-mail address is not published.

Its own pages:

| Page | Shows | Does |
|---|---|---|
| Repositories | Whether each one that is used takes tickets, and who can read them | |
| Issues | The open issues that came from Rampart | Open an issue by hand, comment, assign, add a label, close one that was opened by hand |
| Workflow runs | The last runs in the repositories that are used | Run again, run the failed jobs again, stop |
| Workflows | The workflows and whether they are on | Start (branch and inputs), switch off, switch on |

**The ticket of a finding cannot be closed on the page.** Rampart closes it when the finding is closed; closed by hand, it would say that something is fixed which a scan still finds.

What a button can touch is limited here and not in the browser: only the repositories of the connection, and only issues that have the label `rampart`. Who may press them is
Rampart's decision (`integrations.manage`), and Rampart writes each press to its audit log.

## How it behaves

- **One ticket, once.** The text of each ticket ends with a line that holds its Rampart id. When an answer was lost, that line is looked for before another ticket is opened: first in
  the newest 100 issues of each repository, because GitHub's search knows a new issue later than its list does, then with the search. It is not a label, because a label for each
  ticket would fill the repository's list of labels.
- **Nobody is called by accident.** An `@name` in the text of a scanner is broken with an invisible character, or GitHub would write to a stranger who has that name.
- **A moved repository keeps working.** Its redirect is followed with the same method, and only on the same host. The usual way turns the request that closes an issue into one that
  reads it: a success that closes nothing.
- **Limits are respected.** When GitHub asks to wait, Rampart is told for how long, and stops the connection for that time. No ticket loses a try.
- **An error says whose it is.** A refused token stops the connection. A repository that was chosen for one team and is gone fails that team's tickets, and no others.
- **Webhooks** must carry the signature of a secret. A message without one, or with no secret set in Rampart, is refused.

## Develop

```sh
go test -race ./...          # against a small stand-in for GitHub (fake_test.go)
scripts/check-chart.sh       # the chart, and the examples above, against Rampart's CRDs
```

CI also installs the chart on a kind cluster, and runs the image against the **real GitHub**: it opens an issue in this repository, finds it, comments, labels, closes and reopens it,
and starts, stops and repeats the workflow *Probe*. In a second run a **running Rampart** does the work: findings get issues, an issue that somebody closes reaches the finding, a fault
that is fixed closes its issue, one that comes back opens it again, an issue that a person opened is linked and followed, and a wrong token loses nothing. The closed issues named *Test ticket of CI* and *Test of CI with Rampart* come
from there.

CI also runs the test that every tracker container has to pass, `hack/tracker-check` of Rampart.

`api/tracker/v1/tracker.proto` is a copy of Rampart's; CI compares the two. The repository variable `RAMPART_REF` names the branch or tag of Rampart it is compared with (`main` when
it is empty).

**Release**: the image first (tag `v0.1.0`), then the chart (tag `chart-v0.1.0`). `appVersion` in `Chart.yaml` is the image the chart installs.

### Not done yet

- CI assigns an issue to nobody and to an address without an account. It gives none to a real person, because GitHub would write to them at each run.
- GitHub has never sent a webhook to a running Rampart: it cannot reach the machine of CI, so the test sends the message that GitHub would.
- Never tried with a GitHub App of a real organization, nor with a GitHub Enterprise Server. The tests check both against the stand-in only.
