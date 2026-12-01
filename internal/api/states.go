package api

import "strings"

// openStates are the statuses a distribution's tracker gives a CVE it has not
// fixed, least settled first. A CVE open in several releases or packages is
// shown under the least settled of them, so "no status" wins over "no
// advisory planned", which wins over "ignored". The empty state means the
// tracker records nothing, or the feed has no tracker behind it.
var openStates = []string{"", "unanalysed", "undetermined", "no-dsa", "postponed", "ignored", "end-of-life", "unimportant"}

// stateArraySQL is openStates as a SQL array literal, stateRankSQL the
// position of a row's state in it (1-based), and stateOfRankSQL the way back.
var stateArraySQL = "ARRAY['" + strings.Join(openStates, "','") + "']"
var stateRankSQL = "COALESCE(array_position(" + stateArraySQL + ", state), 1)"

func stateOfRankSQL(rank string) string { return "(" + stateArraySQL + ")[" + rank + "]" }

// stateRank returns a state's 1-based position, or 0 when it is not a state.
// The API spells the empty state "none".
func stateRank(name string) int {
	if name == "none" {
		return 1
	}
	for i, s := range openStates {
		if s == name && s != "" {
			return i + 1
		}
	}
	return 0
}
