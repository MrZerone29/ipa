// Package jobs runs long operations (App Store downloads, decryptions,
// uploads) in the background and keeps their progress and log for the web UI.
package jobs

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kind names a job type.
type Kind string

const (
	KindDownload Kind = "download"
	KindDecrypt  Kind = "decrypt"
	KindUpload   Kind = "upload"
)

// State is a job's lifecycle state.
type State string

const (
	StateQueued  State = "queued"
	StateRunning State = "running"
	StateDone    State = "done"
	StateFailed  State = "failed"
	StateCancel  State = "canceled"
)

// Job is one background operation. Fields other than through Output are
// guarded by the manager lock.
type Job struct {
	ID         string    `json:"id"`
	Kind       Kind      `json:"kind"`
	Title      string    `json:"title"`
	State      State     `json:"state"`
	Stage      string    `json:"stage"`
	Progress   int64     `json:"progress"`
	Total      int64     `json:"total"`
	Output     string    `json:"output"`
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	StartedAt  time.Time `json:"startedAt,omitzero"`
	FinishedAt time.Time `json:"finishedAt,omitzero"`
	LogPath    string    `json:"logPath"`

	cancel context.CancelFunc
}

// Snapshot is a copy of a job safe to hand to the UI.
type Snapshot struct {
	ID       string `json:"id"`
	Kind     Kind   `json:"kind"`
	Title    string `json:"title"`
	State    State  `json:"state"`
	Stage    string `json:"stage"`
	Progress int64  `json:"progress"`
	Total    int64  `json:"total"`
	Output   string `json:"output"`
	// OutputFile is Output relative to the data root, filled in by the web
	// server so the UI can link to /api/files/... for a remote download.
	OutputFile string    `json:"outputFile,omitempty"`
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	StartedAt  time.Time `json:"startedAt,omitzero"`
	FinishedAt time.Time `json:"finishedAt,omitzero"`
}

// Fn is the work of a job. It reports progress through run and returns the
// output path or name of what it produced.
type Fn func(ctx context.Context, run *Run) (output string, err error)

// ErrCanceled is returned by a job that stopped because it was canceled.
var ErrCanceled = errors.New("job canceled")

// Manager runs and tracks jobs. It keeps at most maxRetained finished jobs.
type Manager struct {
	dir        string
	maxRetain  int
	mu         sync.Mutex
	jobs       map[string]*Job
	order      []string
	now        func() time.Time
	nextID     int
	closed     bool
	onFinished func(Snapshot)
	mirror     io.Writer
}

// NewManager creates a manager that stores job logs under dir.
func NewManager(dir string, maxRetained int) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create jobs dir: %w", err)
	}

	if maxRetained <= 0 {
		maxRetained = 100
	}

	return &Manager{
		dir:       dir,
		maxRetain: maxRetained,
		jobs:      map[string]*Job{},
		now:       time.Now,
	}, nil
}

// Start registers and launches a job. The returned snapshot is its initial
// state; progress is polled with Get/List.
func (m *Manager) Start(kind Kind, title string, fn Fn) (Snapshot, error) {
	m.mu.Lock()

	if m.closed {
		m.mu.Unlock()
		return Snapshot{}, errors.New("job manager is closed")
	}

	m.nextID++

	job := &Job{
		ID:        fmt.Sprintf("%s-%d-%d", kind, m.now().Unix(), m.nextID),
		Kind:      kind,
		Title:     title,
		State:     StateQueued,
		CreatedAt: m.now(),
	}
	job.LogPath = filepath.Join(m.dir, job.ID+".log")

	m.jobs[job.ID] = job
	m.order = append(m.order, job.ID)
	snapshot := job.snapshot()

	ctx, cancel := context.WithCancel(context.Background())
	job.cancel = cancel

	m.mu.Unlock()

	run := &Run{manager: m, id: job.ID, ctx: ctx}

	go m.execute(job.ID, fn, run, cancel)

	return snapshot, nil
}

func (m *Manager) execute(id string, fn Fn, run *Run, cancel context.CancelFunc) {
	defer cancel()

	m.mu.Lock()
	job := m.jobs[id]
	job.State = StateRunning
	job.StartedAt = m.now()
	m.mu.Unlock()

	output, err := fn(run.ctx, run)

	m.mu.Lock()
	defer m.mu.Unlock()

	job.FinishedAt = m.now()

	switch {
	case err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, ErrCanceled)):
		job.State = StateCancel
		job.Error = "canceled"
		m.appendLog(job.LogPath, "canceled")
	case err != nil:
		job.State = StateFailed
		job.Error = err.Error()
		m.appendLog(job.LogPath, "failed: "+err.Error())
	default:
		job.State = StateDone
		job.Output = output
		m.appendLog(job.LogPath, "done: "+output)
	}

	job.cancel = nil

	if m.onFinished != nil {
		m.onFinished(job.snapshot())
	}

	m.prune()
}

// prune drops the oldest finished jobs beyond maxRetained. Callers hold mu.
func (m *Manager) prune() {
	finished := 0
	for _, id := range m.order {
		if m.jobs[id].State == StateDone || m.jobs[id].State == StateFailed || m.jobs[id].State == StateCancel {
			finished++
		}
	}

	for _, id := range append([]string(nil), m.order...) {
		if finished <= m.maxRetain {
			break
		}

		job := m.jobs[id]
		if job.State == StateDone || job.State == StateFailed || job.State == StateCancel {
			delete(m.jobs, id)
			m.order = removeID(m.order, id)
			os.Remove(job.LogPath)
			finished--
		}
	}
}

func removeID(ids []string, id string) []string {
	for i, v := range ids {
		if v == id {
			return append(ids[:i], ids[i+1:]...)
		}
	}

	return ids
}

// Get returns a snapshot of one job.
func (m *Manager) Get(id string) (Snapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, ok := m.jobs[id]
	if !ok {
		return Snapshot{}, false
	}

	return job.snapshot(), true
}

// List returns every job, newest first.
func (m *Manager) List() []Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]Snapshot, 0, len(m.order))
	for i := len(m.order) - 1; i >= 0; i-- {
		out = append(out, m.jobs[m.order[i]].snapshot())
	}

	return out
}

// Cancel stops a queued or running job.
func (m *Manager) Cancel(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, ok := m.jobs[id]
	if !ok || job.cancel == nil {
		return false
	}

	job.cancel()

	return true
}

// Wait blocks until the job finishes (or the timeout elapses).
func (m *Manager) Wait(ctx context.Context, id string) (Snapshot, error) {
	for {
		m.mu.Lock()
		job, ok := m.jobs[id]
		if !ok {
			m.mu.Unlock()
			return Snapshot{}, fmt.Errorf("unknown job %q", id)
		}

		snap := job.snapshot()
		m.mu.Unlock()

		switch snap.State {
		case StateDone, StateFailed, StateCancel:
			return snap, nil
		}

		select {
		case <-ctx.Done():
			return snap, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Log returns the tail of a job's log file.
func (m *Manager) Log(id string, maxBytes int64) (string, error) {
	m.mu.Lock()
	job, ok := m.jobs[id]
	m.mu.Unlock()

	if !ok {
		return "", fmt.Errorf("unknown job %q", id)
	}

	return tailFile(job.LogPath, maxBytes)
}

func tailFile(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}

		return "", err
	}

	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", err
	}

	size := info.Size()
	offset := int64(0)

	if maxBytes > 0 && size > maxBytes {
		offset = size - maxBytes

		// Drop the partial first line unless the window starts exactly on a
		// line boundary.
		var prev [1]byte
		if _, err := f.ReadAt(prev[:], offset-1); err == nil && prev[0] != '\n' {
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return "", err
			}

			reader := bufio.NewReader(f)
			if _, err := reader.ReadString('\n'); err != nil {
				return "", nil
			}

			data, err := io.ReadAll(reader)
			return string(data), err
		}
	}

	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", err
	}

	data, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}

	return string(data), nil
}

// Close cancels every running job.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.closed = true

	for _, job := range m.jobs {
		if job.cancel != nil {
			job.cancel()
		}
	}
}

// SetMirror makes every job log line also go to w as it is written, so the
// console shows the same log the web UI does, in real time. A nil w turns it
// off.
func (m *Manager) SetMirror(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.mirror = w
}

// mirrorWriter returns the live output writer under the manager lock.
func (m *Manager) mirrorWriter() io.Writer {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.mirror
}

// SetOnFinished registers a callback invoked when a job reaches a final
// state. It runs on the job goroutine with no locks held.
func (m *Manager) SetOnFinished(fn func(Snapshot)) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.onFinished = fn
}

// SortedIDs returns job IDs oldest first. Used by tests.
func (m *Manager) SortedIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := append([]string(nil), m.order...)
	sort.SliceStable(out, func(i, j int) bool { return out[i] < out[j] })

	return out
}

func (j *Job) snapshot() Snapshot {
	return Snapshot{
		ID:         j.ID,
		Kind:       j.Kind,
		Title:      j.Title,
		State:      j.State,
		Stage:      j.Stage,
		Progress:   j.Progress,
		Total:      j.Total,
		Output:     j.Output,
		Error:      j.Error,
		CreatedAt:  j.CreatedAt,
		StartedAt:  j.StartedAt,
		FinishedAt: j.FinishedAt,
	}
}

// Run is the handle a job uses to report progress and write its log. All
// methods are safe for concurrent use.
type Run struct {
	manager *Manager
	id      string
	ctx     context.Context

	logMu sync.Mutex
	log   *os.File
}

// Context is canceled when the job is canceled or the manager closes.
func (r *Run) Context() context.Context {
	return r.ctx
}

// Stage records the current step.
func (r *Run) Stage(stage string) {
	r.manager.mu.Lock()

	if job, ok := r.manager.jobs[r.id]; ok {
		job.Stage = stage
	}

	mirror := r.manager.mirror
	r.manager.mu.Unlock()

	// Never log while holding the manager lock: Logf takes it again.
	if mirror != nil {
		fmt.Fprintf(mirror, "[%s] %s\n", r.id, stage)
	}
}

// Progress records bytes transferred.
func (r *Run) Progress(cur, total int64) {
	r.manager.mu.Lock()
	defer r.manager.mu.Unlock()

	if job, ok := r.manager.jobs[r.id]; ok {
		job.Progress = cur
		job.Total = total
	}
}

// Logf appends a line to the job log, also mirroring it to the manager's
// live output (the console) when one is set.
func (r *Run) Logf(format string, args ...any) {
	r.logMu.Lock()
	defer r.logMu.Unlock()

	if r.log == nil {
		f, err := os.OpenFile(r.manager.logPath(r.id), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return
		}

		r.log = f
	}

	stamp := time.Now().Format("15:04:05")
	fmt.Fprintf(r.log, stamp+" "+format+"\n", args...)

	if mirror := r.manager.mirrorWriter(); mirror != nil {
		fmt.Fprintf(mirror, "[%s] "+stamp+" "+format+"\n", append([]any{r.id}, args...)...)
	}
}

// appendLog writes one timestamped line straight to a job log file, used for
// the final outcome after the job's own writer is closed.
func (m *Manager) appendLog(path, line string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}

	defer f.Close()

	fmt.Fprintf(f, "%s %s\n", time.Now().Format("15:04:05"), line)
}

// Writer returns an io.Writer that appends to the job log.
func (r *Run) Writer() io.Writer {
	return runWriter{r: r}
}

type runWriter struct{ r *Run }

func (w runWriter) Write(p []byte) (int, error) {
	w.r.Logf("%s", strings.TrimRight(string(p), "\n"))

	return len(p), nil
}

// Close releases the log file.
func (r *Run) Close() error {
	r.logMu.Lock()
	defer r.logMu.Unlock()

	if r.log != nil {
		err := r.log.Close()
		r.log = nil

		return err
	}

	return nil
}

func (m *Manager) logPath(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()

	if job, ok := m.jobs[id]; ok {
		return job.LogPath
	}

	return filepath.Join(m.dir, id+".log")
}
