// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
	"context"
	"encoding/json"
	"time"
)

// ScoresInterval is how often a node's health, hardening and performance
// scores are refreshed. Webux runs its health checks as commands on every
// GET /api/health, so these are read far less often than status.
const ScoresInterval = 5 * time.Minute

// Score is one 0–100 score as shown on the fleet overview.
type Score struct {
	Pct    int    `json:"pct"`
	Level  string `json:"level,omitempty"`  // e.g. "Hardened", "Tuned"
	Rank   string `json:"rank,omitempty"`   // Bronze | Silver | Gold | Platinum
	Passed int    `json:"passed,omitempty"` // health: checks passed
	Total  int    `json:"total,omitempty"`  // health: checks run
}

// Scores holds whichever of the three scores the node reported. A node on an
// older Webux without one of the endpoints simply leaves it out.
type Scores struct {
	Health      *Score `json:"health,omitempty"`
	Security    *Score `json:"security,omitempty"`
	Performance *Score `json:"performance,omitempty"`
}

// fetchScores reads the three scores. It returns nil only if none could be read.
func fetchScores(ctx context.Context, c *Client) *Scores {
	var out Scores
	var h struct {
		Results []struct {
			Pass bool `json:"pass"`
		} `json:"results"`
	}
	if err := c.GetJSON(ctx, "/api/health", &h); err == nil && len(h.Results) > 0 {
		p := 0
		for _, r := range h.Results {
			if r.Pass {
				p++
			}
		}
		out.Health = &Score{Pct: p * 100 / len(h.Results), Passed: p, Total: len(h.Results)}
	}
	read := func(path string) *Score {
		var s struct {
			Pct   *int   `json:"pct"`
			Level string `json:"level"`
			Rank  string `json:"rank"`
		}
		if err := c.GetJSON(ctx, path, &s); err != nil || s.Pct == nil {
			return nil
		}
		return &Score{Pct: clampPct(*s.Pct), Level: s.Level, Rank: s.Rank}
	}
	// GET returns Webux's cached result (re-run at most daily), so this is cheap.
	out.Security = read("/api/hardening")
	out.Performance = read("/api/performance")
	if out.Health == nil && out.Security == nil && out.Performance == nil {
		return nil
	}
	return &out
}

func clampPct(p int) int {
	return max(0, min(100, p))
}

func (s *Scores) json() []byte {
	b, _ := json.Marshal(s)
	return b
}
