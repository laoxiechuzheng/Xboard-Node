package geodata

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

const (
	singboxGeoIPURL   = "https://github.com/laoxiechuzheng/sing-geoip/releases/latest/download/geoip.db"
	singboxGeoSiteURL = "https://github.com/laoxiechuzheng/sing-geosite/releases/latest/download/geosite.db"
	xrayGeoIPURL      = "https://github.com/laoxiechuzheng/v2ray-rules-dat/releases/latest/download/geoip.dat"
	xrayGeoSiteURL    = "https://github.com/laoxiechuzheng/v2ray-rules-dat/releases/latest/download/geosite.dat"
)

var httpClient = &http.Client{}

type download struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	err     error
}

var (
	downloadMu sync.Mutex
	downloads  = make(map[string]*download) // absolute destination, only while in flight
)

func Ensure(dir string, needGeoIP, needGeoSite bool, kernelType string) error {
	return EnsureContext(context.Background(), dir, needGeoIP, needGeoSite, kernelType)
}

func EnsureContext(ctx context.Context, dir string, needGeoIP, needGeoSite bool, kernelType string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create geo_data_dir %q: %w", dir, err)
	}

	type entry struct {
		name string
		url  string
	}

	var files []entry
	if kernelType == "singbox" {
		if needGeoIP {
			files = append(files, entry{"geoip.db", singboxGeoIPURL})
		}
		if needGeoSite {
			files = append(files, entry{"geosite.db", singboxGeoSiteURL})
		}
	} else {
		if needGeoIP {
			files = append(files, entry{"geoip.dat", xrayGeoIPURL})
		}
		if needGeoSite {
			files = append(files, entry{"geosite.dat", xrayGeoSiteURL})
		}
	}

	var firstErr error
	for _, f := range files {
		if err := EnsureFileContext(ctx, dir, f.name, f.url); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			nlog.Core().Warn("geo database auto-download failed", "file", f.name, "error", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func EnsureFile(dir, name, url string) error {
	return EnsureFileContext(context.Background(), dir, name, url)
}

// Each caller can abandon its own wait independently. The transfer is owned
// by the set of waiters, so the first caller's deadline cannot cancel others.
func EnsureFileContext(ctx context.Context, dir, name, url string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dst, err := filepath.Abs(filepath.Join(dir, name))
	if err != nil {
		return fmt.Errorf("resolve geo database path: %w", err)
	}

	downloadMu.Lock()
	call := downloads[dst]
	if call == nil {
		transfer, cancel := context.WithCancel(context.WithoutCancel(ctx))
		call = &download{done: make(chan struct{}), cancel: cancel}
		downloads[dst] = call
		go func() {
			defer cancel()
			call.err = ensureDestination(transfer, dst, name, url)
			downloadMu.Lock()
			if downloads[dst] == call {
				delete(downloads, dst)
			}
			close(call.done)
			downloadMu.Unlock()
		}()
	}
	call.waiters++
	downloadMu.Unlock()

	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		downloadMu.Lock()
		call.waiters--
		if call.waiters == 0 && downloads[dst] == call {
			delete(downloads, dst)
			call.cancel()
		}
		downloadMu.Unlock()
		return ctx.Err()
	}
}

func ensureDestination(ctx context.Context, dst, name, url string) error {
	if _, err := os.Stat(dst); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat geo database: %w", err)
	}
	nlog.Core().Info("geo database missing, downloading automatically", "file", name, "url", url)
	if err := atomicDownloadContext(ctx, dst, url); err != nil {
		return err
	}
	if fi, err := os.Stat(dst); err == nil {
		nlog.Core().Info("geo database ready", "file", name, "size_kb", fi.Size()/1024)
	}
	return nil
}

func atomicDownload(dst, url string) error {
	return atomicDownloadContext(context.Background(), dst, url)
}

func atomicDownloadContext(parent context.Context, dst, url string) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create geo download request: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("http get %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status from %s: %s", url, resp.Status)
	}

	f, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return fmt.Errorf("write geo database: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	// A transport can finish its last read after cancellation. Serialize
	// only the commit with last-waiter cancellation, not the HTTP transfer.
	downloadMu.Lock()
	defer downloadMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("rename to destination: %w", err)
	}
	return nil
}
