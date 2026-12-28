package controlplane

import (
	"slices"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestMailboxCommitsOnlyAcceptedFields(t *testing.T) {
	for _, tc := range []struct {
		name         string
		core, policy uint64
	}{
		{"no accepted fields", 0, 0}, {"only core", 1, 0}, {"only policy", 0, 1}, {"both", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, delayed := range []bool{false, true} {
				m := NewNodeMailbox()
				m.MarkReady()
				seq := m.Reserve(EventSyncConfig)
				userSeq := m.Reserve(EventSyncUsers)
				e := Event{Type: EventSyncConfig, Received: seq, Config: &model.NodeSpec{ServerPort: 9443, DeviceLimitPolicy: &model.DeviceLimitPolicy{Enforce: true}}}
				if !delayed {
					m.Apply(e)
				}
				m.Apply(Event{Type: EventSyncUserKick, KickUUID: "kick"})
				m.CommitConfig(tc.core, tc.policy)
				m.ReplaceBaseline([]model.UserSpec{{ID: 9}}, userSeq)
				if delayed {
					m.Apply(e)
				}
				m.Apply(Event{Type: EventSyncUsers, Received: userSeq, Users: []model.UserSpec{{ID: 1}}})
				m.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{{ID: 2}}})
				st := m.DrainIfReady()
				if st.HasConfig != (tc.core == 0) || st.ConfigReceived != 1-tc.core || st.PolicyReceived != 1-tc.policy || (st.Policy != nil && st.Policy.Enforce) != (tc.policy == 0) || !slices.Equal(st.Kicks, []string{"kick"}) {
					t.Fatalf("delayed=%t invalid field boundaries: %+v", delayed, st)
				}
				if !st.HasUsers || len(st.Users) != 2 || st.Users[0].ID != 9 || st.Users[1].ID != 2 || len(st.UserMarks) != 1 || st.UserMarks[0].Received != 2 || st.UserMarks[0].All || !slices.Equal(st.UserMarks[0].IDs, []int{2}) {
					t.Fatalf("delayed=%t stale user grant or lost delta: %+v", delayed, st)
				}
			}
		})
	}
}

func TestMailboxNewerMalformedPolicyDoesNotReviveOldEnable(t *testing.T) {
	m := NewNodeMailbox()
	m.MarkReady()
	m.Apply(Event{Type: EventSyncConfig, Config: &model.NodeSpec{ServerPort: 8443, DeviceLimitPolicy: &model.DeviceLimitPolicy{Enforce: true}}})
	cut := m.initialConfigGeneration()
	m.Apply(Event{Type: EventSyncConfig, Config: &model.NodeSpec{ServerPort: 9443, DeviceLimitPolicy: &model.DeviceLimitPolicy{Invalid: true}}})
	m.CommitConfig(cut, cut)
	st := m.DrainIfReady()
	if !st.HasConfig || st.Config.ServerPort != 9443 || st.ConfigReceived != 2 || st.PolicyReceived != 0 || st.Policy != nil || st.Config.DeviceLimitPolicy != nil {
		t.Fatalf("stale enable replayed or fresh core dropped: %+v", st)
	}
}

func TestMachineInitialCommitsOnlyVerifiedRESTEnable(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(map[bool]string{false: "accepted", true: "rejected"}[reject], func(t *testing.T) {
			mb := NewNodeMailbox()
			// The receive order is already reserved, but the WS callback
			// is still translating when the config request starts.
			seq := mb.Reserve(EventSyncConfig)
			cut := mb.initialConfigGeneration()
			rest := &model.NodeSpec{
				Protocol: "vless", ServerPort: 8443, TLS: 2,
				TLSSettings:       map[string]any{"server_name": "origin.test"},
				DeviceLimitPolicy: &model.DeviceLimitPolicy{Enforce: true, FixedThreshold: 4},
			}
			b := Bootstrap{Mailbox: mb, Config: rest}
			mb.Apply(Event{Type: EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", ServerPort: 9443, DeviceLimitPolicy: &model.DeviceLimitPolicy{Invalid: true}}})
			if _, _, err := mb.seedInitial(&b, cut, 0); err != nil {
				t.Fatal(err)
			}
			rest.TLSSettings["server_name"] = "mutated.test"
			rest.DeviceLimitPolicy.FixedThreshold = 7
			if b.Enable.Source == nil || b.Enable.Source.ServerPort != 8443 || b.Enable.Source.TLSSettings["server_name"] != "origin.test" || b.Enable.Source.DeviceLimitPolicy.FixedThreshold != 4 {
				t.Fatal("REST enable lost its original source")
			}
			mb.Apply(Event{Type: EventSyncConfig, Received: seq, Reset: &PolicyReset{}})
			checked := false
			b.ResolveEnable(func(e PendingEnable) bool { checked = true; return reject })
			mb.MarkReady()
			state := mb.DrainIfReady()
			if !checked || b.Config.ServerPort != 9443 || (state.Reset != nil) != reject || (b.Config.DeviceLimitPolicy == nil) != reject || !reject && b.Config.DeviceLimitPolicy.FixedThreshold != 4 {
				t.Fatal("a late disable was discarded or replayed across the wrong boundary")
			}
		})
	}
}
