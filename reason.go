package main

import "strings"

// Why a ticket is done, in the words of Rampart. "wont_do" makes Rampart ask for an acceptance of the risk, "false_positive" and "not_affected" make
// it ask a person to look, and after the others a scan decides.
const (
	fixed         = "fixed"
	wontDo        = "wont_do"
	falsePositive = "false_positive"
	notAffected   = "not_affected"
	duplicate     = "duplicate"
	other         = "other"
)

var reasons = []string{fixed, wontDo, falsePositive, notAffected, duplicate, other}

// known are labels that leave no doubt. "wontfix" and "duplicate" come with every repository of GitHub.
var known = map[string]string{
	"wontfix": wontDo, "wont fix": wontDo, "won't fix": wontDo, "won't do": wontDo, "risk accepted": wontDo, "accepted risk": wontDo,
	"false positive": falsePositive, "not affected": notAffected, "not vulnerable": notAffected, "duplicate": duplicate,
}

func plainLabel(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("’", "'", "-", " ", "_", " ").Replace(strings.ToLower(s))), " ")
}

// reason reads a closed issue. GitHub knows only "completed", "not planned" and "duplicate", so a label that says more counts before them.
func (t *target) reason(i issue) string {
	for _, names := range []map[string]string{t.reasons, known} {
		found := map[string]bool{}
		for _, l := range i.Labels {
			found[names[plainLabel(l.Name)]] = true
		}
		// With more than one, the one that a person has to look at.
		for _, why := range []string{falsePositive, notAffected, wontDo, duplicate, other, fixed} {
			if found[why] {
				return why
			}
		}
	}
	switch i.StateReason {
	case "completed":
		return fixed
	case "not_planned":
		return wontDo
	case "duplicate":
		return duplicate
	}
	return other
}
