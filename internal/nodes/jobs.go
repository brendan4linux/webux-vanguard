// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DiscoveryJob is a saved network discovery scan that reruns on a schedule.
type DiscoveryJob struct {
	ID             int64       `json:"id"`
	Name           string      `json:"name"`
	Targets        string      `json:"targets"`
	Ports          []int       `json:"ports"`
	Enabled        bool        `json:"enabled"`
	CreatedAt      int64       `json:"created_at"`
	CreatedBy      string      `json:"created_by"`
	LastRunAt      int64       `json:"last_run_at"`
	LastStatus     string      `json:"last_status"` // "" never run | ok | partial | error
	LastError      string      `json:"last_error,omitempty"`
	LastSeconds    float64     `json:"last_seconds"`
	LastScanned    int         `json:"last_scanned"`
	LastResponding int         `json:"last_responding"`
	LastWebux      int         `json:"last_webux"`
	New            int         `json:"new"`               // Webux servers in the last results not yet enrolled
	Running        bool        `json:"running"`           // a run is in progress now
	NextRunAt      int64       `json:"next_run_at"`       // 0 = not scheduled (paused or interval off)
	Results        []Candidate `json:"results,omitempty"` // only from GetJob
}

// JobInput creates or edits a job.
type JobInput struct {
	Name    string `json:"name"`
	Targets string `json:"targets"`
	Ports   []int  `json:"ports"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// ValidateScan checks a target spec and port list the same way for manual
// scans and saved jobs, returning the expanded addresses.
func ValidateScan(targets string, ports []int) (int, []int, error) {
	addrs, err := ExpandTargets(targets)
	if err != nil {
		return 0, nil, err
	}
	if len(ports) == 0 {
		ports = []int{8989}
	}
	if len(ports) > 4 {
		return 0, nil, errors.New("scan at most 4 ports at a time")
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return 0, nil, errors.New("invalid port")
		}
	}
	if len(addrs)*len(ports) > 2*MaxDiscoveryHosts {
		return 0, nil, errors.New("too many address/port combinations; narrow the range")
	}
	return len(addrs), ports, nil
}

func (in *JobInput) normalise() error {
	in.Name = strings.TrimSpace(in.Name)
	in.Targets = strings.TrimSpace(in.Targets)
	if in.Name == "" || len(in.Name) > 64 {
		return errors.New("give the job a name (up to 64 characters)")
	}
	_, ports, err := ValidateScan(in.Targets, in.Ports)
	if err != nil {
		return err
	}
	in.Ports = ports
	return nil
}

func joinPorts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

func splitPorts(s string) []int {
	out := []int{}
	for _, f := range strings.Split(s, ",") {
		if p, err := strconv.Atoi(strings.TrimSpace(f)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

const jobCols = `id, name, targets, ports, enabled, created_at, created_by, last_run_at, last_status,
	last_error, last_seconds, last_scanned, last_responding, last_webux, results_json`

func scanJob(row interface{ Scan(...any) error }) (*DiscoveryJob, string, error) {
	var j DiscoveryJob
	var ports, results string
	var en int
	if err := row.Scan(&j.ID, &j.Name, &j.Targets, &ports, &en, &j.CreatedAt, &j.CreatedBy, &j.LastRunAt,
		&j.LastStatus, &j.LastError, &j.LastSeconds, &j.LastScanned, &j.LastResponding, &j.LastWebux, &results); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", ErrNotFound
		}
		return nil, "", err
	}
	j.Ports, j.Enabled = splitPorts(ports), en == 1
	return &j, results, nil
}

// decorate fills New from the stored results, re-checked against what is
// enrolled now (servers enrolled since the run no longer count as new).
func (s *Store) decorate(j *DiscoveryJob, results string, keep bool) {
	var cs []Candidate
	if json.Unmarshal([]byte(results), &cs) != nil {
		cs = nil
	}
	for i := range cs {
		cs[i].Existing = ""
	}
	s.MarkExisting(cs)
	j.New = 0
	for _, c := range cs {
		if c.IsWebux && c.Existing == "" && c.Error == "" {
			j.New++
		}
	}
	if keep {
		if cs == nil {
			cs = []Candidate{}
		}
		j.Results = cs
	}
}

// ListJobs returns every saved job without results.
func (s *Store) ListJobs() ([]DiscoveryJob, error) {
	rows, err := s.DB.Query(`SELECT ` + jobCols + ` FROM discovery_jobs ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DiscoveryJob{}
	var raw []string
	for rows.Next() {
		j, res, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *j)
		raw = append(raw, res)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		s.decorate(&out[i], raw[i], false)
	}
	return out, nil
}

// GetJob returns one job with its last results.
func (s *Store) GetJob(id int64) (*DiscoveryJob, error) {
	j, res, err := scanJob(s.DB.QueryRow(`SELECT `+jobCols+` FROM discovery_jobs WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	s.decorate(j, res, true)
	return j, nil
}

// CreateJob saves a new discovery job.
func (s *Store) CreateJob(in JobInput, by string) (*DiscoveryJob, error) {
	if err := in.normalise(); err != nil {
		return nil, err
	}
	en := 1
	if in.Enabled != nil && !*in.Enabled {
		en = 0
	}
	res, err := s.DB.Exec(`INSERT INTO discovery_jobs (name, targets, ports, enabled, created_at, created_by) VALUES (?,?,?,?,?,?)`,
		in.Name, in.Targets, joinPorts(in.Ports), en, time.Now().Unix(), by)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("a discovery job named %q already exists", in.Name)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetJob(id)
}

// UpdateJob edits a job's name, targets, ports or paused state.
func (s *Store) UpdateJob(id int64, in JobInput) (*DiscoveryJob, error) {
	cur, err := s.GetJob(id)
	if err != nil {
		return nil, err
	}
	if in.Name == "" {
		in.Name = cur.Name
	}
	if in.Targets == "" {
		in.Targets = cur.Targets
	}
	if len(in.Ports) == 0 {
		in.Ports = cur.Ports
	}
	if err := in.normalise(); err != nil {
		return nil, err
	}
	en := cur.Enabled
	if in.Enabled != nil {
		en = *in.Enabled
	}
	// Changing what is scanned invalidates the old results.
	reset := in.Targets != cur.Targets || joinPorts(in.Ports) != joinPorts(cur.Ports)
	q := `UPDATE discovery_jobs SET name=?, targets=?, ports=?, enabled=? WHERE id=?`
	if reset {
		q = `UPDATE discovery_jobs SET name=?, targets=?, ports=?, enabled=?, last_run_at=0, last_status='',
			last_error='', last_seconds=0, last_scanned=0, last_responding=0, last_webux=0, results_json='[]' WHERE id=?`
	}
	if _, err := s.DB.Exec(q, in.Name, in.Targets, joinPorts(in.Ports), boolInt(en), id); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("a discovery job named %q already exists", in.Name)
		}
		return nil, err
	}
	return s.GetJob(id)
}

// DeleteJob removes a job.
func (s *Store) DeleteJob(id int64) error {
	res, err := s.DB.Exec(`DELETE FROM discovery_jobs WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) recordJobRun(id int64, status, errMsg string, secs float64, scanned int, cands []Candidate) error {
	webux := 0 // Discover omits hosts with nothing listening, so every candidate responded
	for _, c := range cands {
		if c.IsWebux {
			webux++
		}
	}
	if cands == nil {
		cands = []Candidate{}
	}
	// Existing is recomputed when read; don't freeze it in.
	for i := range cands {
		cands[i].Existing = ""
	}
	b, _ := json.Marshal(cands)
	_, err := s.DB.Exec(`UPDATE discovery_jobs SET last_run_at=?, last_status=?, last_error=?, last_seconds=?,
		last_scanned=?, last_responding=?, last_webux=?, results_json=? WHERE id=?`,
		time.Now().Unix(), status, errMsg, secs, scanned, len(cands), webux, string(b), id)
	return err
}

// ── Scheduler ──────────────────────────────────────────────────────────────

// JobRunner runs saved discovery jobs every Interval() and on demand.
type JobRunner struct {
	Store *Store
	// Interval returns the current rerun interval (read from Settings each
	// tick so changes apply without a restart); 0 = scheduled runs off.
	Interval func() time.Duration
	// OnRun is told about every finished run (for the audit log).
	OnRun func(j *DiscoveryJob, by string)
	// Timeout bounds one run. Defaults to 5 minutes.
	Timeout time.Duration

	mu      sync.Mutex
	running map[int64]bool
}

// Decorate fills Running and NextRunAt for display.
func (r *JobRunner) Decorate(js []DiscoveryJob) {
	r.mu.Lock()
	defer r.mu.Unlock()
	iv := r.Interval()
	for i := range js {
		j := &js[i]
		j.Running = r.running[j.ID]
		j.NextRunAt = 0
		if j.Enabled && iv > 0 {
			if j.LastRunAt == 0 {
				j.NextRunAt = time.Now().Unix()
			} else {
				j.NextRunAt = j.LastRunAt + int64(iv/time.Second)
			}
		}
	}
}

// Run checks once a minute for jobs that are due. Blocks until ctx ends.
func (r *JobRunner) Run(ctx context.Context) {
	// Give the server a moment to start before the first sweep.
	select {
	case <-ctx.Done():
		return
	case <-time.After(30 * time.Second):
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		r.RunDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunDue runs, one after another, every enabled job whose interval has passed.
func (r *JobRunner) RunDue(ctx context.Context) {
	iv := r.Interval()
	if iv <= 0 {
		return
	}
	jobs, err := r.Store.ListJobs()
	if err != nil {
		slog.Error("discovery jobs: list", "err", err)
		return
	}
	now := time.Now()
	for _, j := range jobs {
		if ctx.Err() != nil {
			return
		}
		if !j.Enabled || now.Sub(time.Unix(j.LastRunAt, 0)) < iv {
			continue
		}
		r.RunJob(ctx, j.ID, "system")
	}
}

// Start runs a job in the background; false if it is already running.
func (r *JobRunner) Start(id int64, by string) bool {
	r.mu.Lock()
	busy := r.running[id]
	r.mu.Unlock()
	if busy {
		return false
	}
	go r.RunJob(context.Background(), id, by)
	return true
}

// RunJob scans a job's targets now and stores the results.
func (r *JobRunner) RunJob(ctx context.Context, id int64, by string) {
	r.mu.Lock()
	if r.running == nil {
		r.running = map[int64]bool{}
	}
	if r.running[id] {
		r.mu.Unlock()
		return
	}
	r.running[id] = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.running, id)
		r.mu.Unlock()
	}()

	j, err := r.Store.GetJob(id)
	if err != nil {
		return
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	start := time.Now()
	addrs, err := ExpandTargets(j.Targets)
	if err != nil {
		r.Store.recordJobRun(id, "error", err.Error(), 0, 0, nil)
	} else {
		rctx, cancel := context.WithTimeout(ctx, timeout)
		cands := Discover(rctx, addrs, j.Ports)
		status := "ok"
		if rctx.Err() != nil {
			status = "partial"
		}
		cancel()
		r.Store.recordJobRun(id, status, "", time.Since(start).Seconds(), len(addrs)*len(j.Ports), cands)
	}
	if r.OnRun != nil {
		if done, err := r.Store.GetJob(id); err == nil {
			r.OnRun(done, by)
		}
	}
}
