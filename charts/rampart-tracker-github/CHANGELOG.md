# Changelog

## [0.1.0]

First release. A Rampart ticket tracker for GitHub (gRPC): issues are opened, found again, commented, closed and reopened, also one that a person links to a finding or gives to somebody; people, teams, applications and severities are mapped on the tracker's screen in Rampart; four pages of its own show repositories, issues, workflow runs and workflows. The chart installs it and creates the `ClusterExternalTracker` (`tracker.scope: cluster`, the default) or the `ExternalTracker` (`tracker.scope: namespace`) that tells Rampart about it.
