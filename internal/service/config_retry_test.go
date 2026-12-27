package service

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
)

func configRetryService() (*Service, *fakeKernel, *blockingPollSource) {
	k := &fakeKernel{running: true, reloadErr: errors.New("restart required"), startErr: errors.New("port busy")}
	src := newBlockingPollSource()
	s := newPollingTestService(k, src)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}})
	s.appliedState.Config = s.lastConfig
	s.appliedState.Users = s.lastUsers
	return s, k, src
}

func TestWSConfigRetryAfterRestartFailure(t *testing.T) {
	s, k, src := configRetryService()
	old := s.lastConfig
	next := &model.NodeSpec{Protocol: "vless", ServerPort: 9443}
	event := controlplane.Event{Type: controlplane.EventSyncConfig, Config: next}
	ctx := t.Context()

	// The pull began before a newer desired config arrived. A failed
	// restart must not give this older snapshot priority over that push.
	s.pullViaAPIAsync(ctx)
	src.waitPoll(t)
	s.handleWSEvent(ctx, event)
	if k.reloadCalls != 1 || k.startCalls != 1 || s.appliedState.Config != old || s.lastConfig != next {
		t.Fatal("restart failure should keep the old applied and the new desired config")
	}
	if s.lastConfigHash == computeConfigHash(next) {
		t.Error("failed WS config is already marked applied")
	}
	stale := &model.NodeSpec{Protocol: "vless", ServerPort: 9555}
	src.reply(t, pollReply{snapshot: controlplane.Snapshot{Config: stale}})
	result := receivePullResult(t, s)
	waitPullIdle(t, s)
	s.applyPullResult(ctx, result)
	if k.reloadCalls != 1 || k.startCalls != 1 || s.lastConfig != next || s.stalePullDiscards != 1 {
		t.Fatal("stale pull replaced a failed but newer WS config")
	}
	src.waitPoll(t)

	k.startErr = nil
	s.handleWSEvent(ctx, event)
	if k.reloadCalls != 2 || k.startCalls != 2 || s.appliedState.Config != next || s.lastConfigHash != computeConfigHash(next) {
		t.Fatalf("identical WS config was not retried: reloads=%d starts=%d", k.reloadCalls, k.startCalls)
	}
	s.handleWSEvent(ctx, event)
	if k.reloadCalls != 2 || k.startCalls != 2 || s.configEventSeq.Load() != 3 {
		t.Fatal("successful WS config was not deduplicated or its generation did not advance")
	}
	src.reply(t, pollReply{snapshot: controlplane.Snapshot{Config: next}})
	s.applyPullResult(ctx, receivePullResult(t, s))
	waitPullIdle(t, s)
	if k.reloadCalls != 2 || k.startCalls != 2 || s.stalePullDiscards != 0 {
		t.Fatal("matching reconciliation pull reapplied the successful config")
	}
}

func TestRESTConfigRetryAfterRestartFailure(t *testing.T) {
	s, k, _ := configRetryService()
	old := s.lastConfig
	headers := make(chan string, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/server/UniProxy/config", func(w http.ResponseWriter, r *http.Request) {
		tag := r.Header.Get("If-None-Match")
		headers <- tag
		if tag == `"candidate"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"candidate"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"protocol":"vless","server_port":9443}`))
	})
	mux.HandleFunc("/api/v1/server/UniProxy/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111"}]}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	s.source = controlplane.NewPanelControlPlane(config.PanelConfig{URL: server.URL, NodeID: 1}, config.WSConfig{}, s.cfg.Kernel)
	ctx := t.Context()
	poll := func(wantTag string) pullResult {
		t.Helper()
		s.pullViaAPIAsync(ctx)
		result := receivePullResult(t, s)
		waitPullIdle(t, s)
		if got := <-headers; got != wantTag {
			t.Fatalf("If-None-Match = %q, want %q", got, wantTag)
		}
		s.applyPullResult(ctx, result)
		return result
	}

	first := poll("")
	if first.config == nil || first.config.ServerPort != 9443 || k.reloadCalls != 1 || k.startCalls != 1 || s.appliedState.Config != old {
		t.Fatal("failed REST candidate must not replace the running configuration")
	}
	if s.lastConfigHash == first.configHash {
		t.Error("failed REST config is already marked applied")
	}
	k.reloadErr, k.startErr = nil, nil
	second := poll("")
	if second.configHash != first.configHash || k.reloadCalls != 2 || k.startCalls != 1 || s.appliedState.Config != second.config || s.lastConfigHash != first.configHash {
		t.Fatal("unchanged REST config did not apply on retry")
	}
	if result := poll(`"candidate"`); result.config != nil {
		t.Fatal("expected a 304 after successful retry")
	}
	s.invalidateConfigCache()
	if result := poll(""); result.configHash != first.configHash || k.reloadCalls != 2 || k.startCalls != 1 {
		t.Fatal("304 or a 200 with an applied hash triggered another kernel change")
	}
}

func TestConfigRetryAfterFailedCertReload(t *testing.T) {
	s, k, src := configRetryService()
	old := s.lastConfig
	appliedHash := s.lastConfigHash
	pendingCertRenewal(s)
	s.applyPullResult(t.Context(), pullResult{})
	if s.appliedState.Config != old || src.configInvalidations.Load() == 0 || s.lastConfigHash == appliedHash {
		t.Fatal("failed certificate reload must invalidate both config deduplication keys")
	}
	k.reloadErr = nil
	s.applyPullResult(t.Context(), pullResult{config: old, configHash: appliedHash})
	if k.reloadCalls != 2 || k.startCalls != 1 || s.lastConfigHash != appliedHash {
		t.Fatal("failed certificate reload was not retried with the unchanged node config")
	}
}
