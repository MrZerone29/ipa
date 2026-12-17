package jobs

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func waitState(t *testing.T, m *Manager, id string, want State) Snapshot {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap, ok := m.Get(id)
		if !ok {
			t.Fatalf("job %s missing", id)
		}

		if snap.State == want {
			return snap
		}

		select {
		case <-ctx.Done():
			t.Fatalf("job %s state = %s, want %s", id, snap.State, want)
		case <-time.After(10 * time.Millisecond):
		}
	}

	t.Fatalf("job %s never reached %s", id, want)

	return Snapshot{}
}

func TestJobLifecycle(t *testing.T) {
	m, err := NewManager(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}

	defer m.Close()

	started := make(chan struct{})

	snap, err := m.Start(KindDecrypt, "decrypt com.example", func(ctx context.Context, run *Run) (string, error) {
		run.Stage("working")
		run.Progress(5, 10)
		run.Logf("hello %s", "world")
		close(started)
		<-ctx.Done()

		return "", ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}

	if snap.State != StateQueued {
		t.Fatalf("initial state %s", snap.State)
	}

	<-started
	waitState(t, m, snap.ID, StateRunning)

	if !m.Cancel(snap.ID) {
		t.Fatal("cancel refused")
	}

	final := waitState(t, m, snap.ID, StateCancel)
	if final.Error != "canceled" {
		t.Fatalf("error = %q", final.Error)
	}
}

func TestJobSuccessAndLog(t *testing.T) {
	m, err := NewManager(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}

	defer m.Close()

	snap, err := m.Start(KindDownload, "download", func(ctx context.Context, run *Run) (string, error) {
		run.Stage("downloading")
		run.Progress(100, 100)
		run.Logf("line one")
		run.Logf("line two")

		return "downloads/app.ipa", nil
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	final, err := m.Wait(ctx, snap.ID)
	if err != nil {
		t.Fatal(err)
	}

	if final.State != StateDone || final.Output != "downloads/app.ipa" {
		t.Fatalf("final = %#v", final)
	}

	if final.Progress != 100 || final.Total != 100 || final.Stage != "downloading" {
		t.Fatalf("progress not recorded: %#v", final)
	}

	log, err := m.Log(snap.ID, 0)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(log, "line one") || !strings.Contains(log, "line two") {
		t.Fatalf("log = %q", log)
	}

	// The outcome is written to the log too, after the job's own lines.
	if !strings.Contains(log, "done: downloads/app.ipa") {
		t.Fatalf("outcome missing from log: %q", log)
	}

	if !strings.HasSuffix(log, "\n") {
		t.Fatalf("log not newline terminated: %q", log)
	}

	// Lines are timestamped.
	if !regexp.MustCompile(`(?m)^\d\d:\d\d:\d\d line one$`).MatchString(log) {
		t.Fatalf("log line not timestamped: %q", log)
	}

	// Tail limit keeps the last line whole (window starts on its boundary:
	// timestamp + space + message + newline).
	tail, err := m.Log(snap.ID, int64(len("00:00:00 done: downloads/app.ipa\n")))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(tail, "done: downloads/app.ipa") {
		t.Fatalf("tail = %q", tail)
	}
}

func TestJobFailure(t *testing.T) {
	m, err := NewManager(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}

	defer m.Close()

	snap, _ := m.Start(KindUpload, "upload", func(ctx context.Context, run *Run) (string, error) {
		return "", errors.New("boom")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	final, err := m.Wait(ctx, snap.ID)
	if err != nil {
		t.Fatal(err)
	}

	if final.State != StateFailed || final.Error != "boom" {
		t.Fatalf("final = %#v", final)
	}
}

func TestJobRetention(t *testing.T) {
	m, err := NewManager(t.TempDir(), 2)
	if err != nil {
		t.Fatal(err)
	}

	defer m.Close()

	var ids []string

	for range 4 {
		snap, _ := m.Start(KindDecrypt, "j", func(ctx context.Context, run *Run) (string, error) {
			return "ok", nil
		})
		ids = append(ids, snap.ID)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := m.Wait(ctx, snap.ID); err != nil {
			t.Fatal(err)
		}
		cancel()
	}

	list := m.List()
	if len(list) != 2 {
		t.Fatalf("retained %d jobs, want 2", len(list))
	}

	if _, ok := m.Get(ids[0]); ok {
		t.Fatal("oldest job not pruned")
	}

	if _, ok := m.Get(ids[3]); !ok {
		t.Fatal("newest job pruned")
	}
}

func TestJobConcurrentProgress(t *testing.T) {
	m, err := NewManager(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}

	defer m.Close()

	snap, _ := m.Start(KindDownload, "race", func(ctx context.Context, run *Run) (string, error) {
		var wg sync.WaitGroup

		for i := range 4 {
			wg.Add(1)

			go func() {
				defer wg.Done()

				for n := range 50 {
					run.Progress(int64(n), 50)
					run.Stage("x")
					run.Logf("worker %d", i)
				}
			}()
		}

		wg.Wait()

		return "", nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := m.Wait(ctx, snap.ID); err != nil {
		t.Fatal(err)
	}
}

func TestManagerClosed(t *testing.T) {
	m, err := NewManager(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}

	m.Close()

	if _, err := m.Start(KindDecrypt, "x", func(ctx context.Context, run *Run) (string, error) { return "", nil }); err == nil {
		t.Fatal("Start after Close succeeded")
	}
}

func TestLogUnknownJob(t *testing.T) {
	m, err := NewManager(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}

	defer m.Close()

	if _, err := m.Log("nope", 0); err == nil {
		t.Fatal("expected error")
	}
}

var _ = os.Getenv

func TestMirrorReceivesLogLines(t *testing.T) {
	var (
		mu  sync.Mutex
		out strings.Builder
	)

	m, err := NewManager(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	m.SetMirror(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()

		return out.Write(p)
	}))

	snap, err := m.Start(KindDecrypt, "mirror", func(ctx context.Context, run *Run) (string, error) {
		run.Stage("working")
		run.Logf("hello %s", "world")

		return "done", nil
	})
	if err != nil {
		t.Fatal(err)
	}

	waitState(t, m, snap.ID, StateDone)

	mu.Lock()
	text := out.String()
	mu.Unlock()

	for _, want := range []string{"working", "hello world"} {
		if !strings.Contains(text, want) {
			t.Errorf("mirror output %q missing %q", text, want)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
