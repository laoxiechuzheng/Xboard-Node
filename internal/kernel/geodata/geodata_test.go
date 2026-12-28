package geodata

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func useTransport(t *testing.T, fn roundTripFunc) {
	t.Helper()
	prev := httpClient
	httpClient = &http.Client{Transport: fn}
	t.Cleanup(func() { httpClient = prev })
}

func TestEnsureFileCoalescesByAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	const url = "https://geo.invalid/file"
	const name = "geoip.dat"
	const data = "complete geo data"
	if err := os.WriteFile(name+".tmp", []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int32
		release := make(chan struct{})
		useTransport(t, func(req *http.Request) (*http.Response, error) {
			requests.Add(1)
			<-release
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(data))}, nil
		})
		const count = 16
		results := make(chan error, count)
		for i := range count {
			path := dir
			if i%2 == 0 {
				path = "."
			}
			go func() { results <- EnsureFile(path, name, url) }()
		}
		synctest.Wait()
		close(release)
		for range count {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		if err := EnsureFile(dir, name, url); err != nil || requests.Load() != 1 {
			t.Errorf("second ensure = %v, requests = %d", err, requests.Load())
		}
	})
	for file, want := range map[string]string{name: data, name + ".tmp": "unrelated"} {
		got, err := os.ReadFile(file)
		if err != nil || string(got) != want {
			t.Fatalf("read %q = %q, %v", file, got, err)
		}
	}
}

func TestEnsureFileSharedFailureAllowsRetry(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int32
		release := make(chan struct{})
		useTransport(t, func(req *http.Request) (*http.Response, error) {
			requests.Add(1)
			<-release
			return nil, io.ErrUnexpectedEOF
		})
		fetch := func() error { return EnsureFile(dir, "geoip.dat", "https://geo.invalid/file") }
		results := make(chan error, 2)
		for range 2 {
			go func() { results <- fetch() }()
		}
		synctest.Wait()
		close(release)
		for range 2 {
			if err := <-results; !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("missing shared error: %v", err)
			}
		}
		if requests.Load() != 1 {
			t.Fatalf("got %d failed requests", requests.Load())
		}
		if err := fetch(); !errors.Is(err, io.ErrUnexpectedEOF) || requests.Load() != 2 {
			t.Fatalf("expected independent retry: %v, requests %d", err, requests.Load())
		}
	})
}

func TestAtomicDownloadDeadline(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "geoip.dat")
	synctest.Test(t, func(t *testing.T) {
		useTransport(t, func(req *http.Request) (*http.Response, error) {
			deadline, ok := req.Context().Deadline()
			if !ok || time.Until(deadline) > 10*time.Minute {
				return nil, errors.New("missing bounded deadline")
			}
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
		if err := atomicDownload(dst, "https://geo.invalid/file"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("request timeout: %v", err)
		}
	})
}

func TestAtomicDownloadDiscardsPartialBody(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "geoip.dat")
	useTransport(t, func(*http.Request) (*http.Response, error) {
		body := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF))
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
	})
	if err := atomicDownload(dst, "https://geo.invalid/file"); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("interrupted download: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("interrupted download left files: %v, %v", files, err)
	}
}

func TestLastWaiterCancelsTransferAndAllowsImmediateRetry(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int32
		firstCanceled := make(chan struct{})
		delayedEOF := make(chan struct{})
		useTransport(t, func(req *http.Request) (*http.Response, error) {
			if requests.Add(1) == 1 {
				<-req.Context().Done()
				close(firstCanceled)
				// Even a late, apparently successful transfer cannot
				// overwrite a replacement or remove its flight.
				<-delayedEOF
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("old"))}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("new"))}, nil
		})
		ctxA, cancelA := context.WithCancel(t.Context())
		defer cancelA()
		ctxB, cancelB := context.WithCancel(t.Context())
		defer cancelB()
		submit := func(ctx context.Context) <-chan error {
			result := make(chan error, 1)
			go func() { result <- EnsureContext(ctx, dir, true, false, "xray") }()
			synctest.Wait()
			return result
		}
		a, b := submit(ctxA), submit(ctxB)
		cancelA()
		if err := <-a; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		synctest.Wait()
		if requests.Load() != 1 {
			t.Fatalf("requests=%d", requests.Load())
		}
		select {
		case <-firstCanceled:
			t.Fatal("canceling the leader canceled another waiter's request")
		default:
		}
		cancelB()
		if err := <-b; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		<-firstCanceled
		if err := <-submit(t.Context()); err != nil {
			t.Fatal(err)
		}
		close(delayedEOF)
		synctest.Wait()
		data, err := os.ReadFile(filepath.Join(dir, "geoip.dat"))
		if err != nil || string(data) != "new" || requests.Load() != 2 {
			t.Fatalf("retry: %q, %v, requests=%d", data, err, requests.Load())
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
			t.Fatalf("leaked temp: %v %v", files, err)
		}
	})
}

func TestOneWaiterTimeoutDoesNotCancelPeers(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int32
		release := make(chan struct{})
		useTransport(t, func(req *http.Request) (*http.Response, error) {
			requests.Add(1)
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-release:
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			}
		})
		fetch := func(ctx context.Context) error {
			return EnsureFileContext(ctx, dir, "geoip.dat", "https://geo.invalid/file")
		}
		first := make(chan error, 1)
		go func() { first <- fetch(t.Context()) }()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := fetch(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		close(release)
		if err := <-first; err != nil || requests.Load() != 1 {
			t.Fatalf("remaining waiter: %v, requests=%d", err, requests.Load())
		}
	})
}
