package config

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/fsnotify/fsnotify"
)

// Watcher serializes file events, debounce, parsing and delivery in one loop.
type Watcher struct {
	path     string
	watcher  *fsnotify.Watcher
	cancel   context.CancelFunc
	done     chan struct{}
	onChange func(*Watcher, []byte) error

	// The loop can publish a replacement while preflight is still checking
	// a prior candidate. Completion only clears the matching pending root.
	mu      sync.Mutex
	applied [sha256.Size]byte
	pending *RootConfig
}

func WatchConfig(ctx context.Context, path string, onChange func(*Config)) (*Watcher, error) {
	return watch(ctx, path, nil, func(w *Watcher, data []byte) error {
		cfg, err := parseConfig(path, data)
		if err == nil {
			onChange(cfg)
			w.mu.Lock()
			w.applied = sha256.Sum256(data)
			w.mu.Unlock()
		}
		return err
	})
}

// A loaded root lets the watcher catch edits made between LoadRoot and Add.
func WatchConfigRoot(ctx context.Context, path string, onChange func(*RootConfig), loaded ...*RootConfig) (*Watcher, error) {
	var initial *RootConfig
	if len(loaded) != 0 {
		initial = loaded[0]
	}
	return watch(ctx, path, initial, func(w *Watcher, data []byte) error {
		root, err := parseRootConfig(path, data)
		if err == nil {
			root.watcher = w
			w.mu.Lock()
			w.pending = root
			w.mu.Unlock()
			onChange(root)
		}
		return err
	})
}

// CompleteReload records the result of layout, certificate and health
// listener preflight. A rejected root can be retried byte-for-byte.
func (r *RootConfig) CompleteReload(accepted bool) {
	w := r.watcher
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if accepted {
		w.applied = r.sourceHash
	}
	if w.pending == r {
		w.pending = nil
	}
}

func (w *Watcher) duplicate(hash [sha256.Size]byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending != nil {
		return hash == w.pending.sourceHash
	}
	return hash == w.applied
}

func watch(ctx context.Context, path string, initial *RootConfig, onChange func(*Watcher, []byte) error) (*Watcher, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	if err = fsw.Add(filepath.Dir(abs)); err != nil {
		fsw.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	w := &Watcher{path: abs, watcher: fsw, cancel: cancel, done: make(chan struct{}), onChange: onChange}
	if initial != nil {
		w.applied = initial.sourceHash
	} else if data, err := os.ReadFile(abs); err == nil {
		w.applied = sha256.Sum256(data)
	}
	go w.loop(ctx, initial != nil)
	nlog.Core().Info("config watcher started", "path", abs)
	return w, nil
}

func (w *Watcher) loop(ctx context.Context, recheck bool) {
	defer close(w.done)
	defer w.watcher.Close()
	const debounce = time.Second
	timer := time.NewTimer(debounce)
	defer timer.Stop()
	if !recheck {
		timer.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-w.watcher.Events:
			if !ok {
				return
			}
			if filepath.Clean(ev.Name) == w.path && ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename|fsnotify.Remove) != 0 {
				timer.Reset(debounce)
			}
		case err, ok := <-w.watcher.Errors:
			if !ok {
				return
			}
			nlog.Core().Warn("config watcher error", "error", err)
			timer.Reset(debounce)
		case <-timer.C:
			data, err := os.ReadFile(w.path)
			if err == nil {
				hash := sha256.Sum256(data)
				if w.duplicate(hash) || ctx.Err() != nil {
					continue
				}
				if err = w.onChange(w, data); err == nil {
					continue
				}
			}
			nlog.Core().Error("config reload failed, keeping current config", "error", err)
		}
	}
}

// Stop waits for any in-flight callback and the underlying watcher to exit.
func (w *Watcher) Stop() {
	w.cancel()
	<-w.done
}
