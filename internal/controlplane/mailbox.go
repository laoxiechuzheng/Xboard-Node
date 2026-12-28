package controlplane

import (
	"errors"
	"sync"

	"github.com/cedar2025/xboard-node/internal/model"
)

// MailboxUserMark keeps the original receipt of a folded snapshot or delta.
// A single drain can contain events from both sides of a REST user request.
type MailboxUserMark struct {
	Received uint64
	IDs      []int
	All      bool
}

// MailboxState is the coalesced snapshot drained from a NodeMailbox.
type MailboxState struct {
	Enable PendingEnable
	// Zero denotes no pending change for this field. In particular a malformed
	// policy may accompany a valid core without advancing the policy boundary.
	ConfigReceived, PolicyReceived, UsersReceived uint64
	Policy                                        *model.DeviceLimitPolicy
	UserMarks                                     []MailboxUserMark
	Reset                                         *PolicyReset
	Kicks                                         []string
	Config                                        *model.NodeSpec
	Users                                         []model.UserSpec
	DeviceUsers                                   map[int][]string
	HasConfig                                     bool
	HasUsers                                      bool
	HasDevices                                    bool
	NeedsReconcile                                bool
	// TouchedUserIDs lists the users named by the deltas folded into Users
	// since the last drain; TouchedAllUsers means a full snapshot was among
	// them. The service uses them to tell which pulled users may be older
	// than these events.
	TouchedUserIDs  []int
	TouchedAllUsers bool
}

// NodeMailbox buffers WS events for a machine-mode node service that is not
// yet ready to process them. Events are coalesced (latest-wins) and drained
// as a single snapshot once the service marks the mailbox as ready.
type NodeMailbox struct {
	// Config and user REST requests start at different times. Keep a
	// separate revision for a reset, which can arrive without a usable core.
	received                      pushReceipts
	fullConfigGen, policyGen      uint64
	dirtyPolicy                   bool
	enable                        PendingEnable
	policy                        *model.DeviceLimitPolicy
	loadingUsers, initialOverflow bool
	reset                         *PolicyReset
	mu                            sync.Mutex
	ready                         bool
	config                        *model.NodeSpec
	users                         []model.UserSpec
	deviceUsers                   map[int][]string
	dirtyConfig                   bool
	dirtyUsers                    bool
	dirtyDevices                  bool
	needsReconcile                bool
	hasFullUserState              bool
	// pendingFullUsers is set while users holds an undrained WS full snapshot.
	pendingFullUsers bool
	// userGen is the highest committed receipt, including a successful REST
	// baseline. A translator that finishes later cannot resurrect older grants.
	userGen      uint64
	fullUsersGen uint64
	// pendingDeltas are the user deltas folded into users since the last
	// drain or full snapshot, kept so ReplaceBaseline can replay them.
	pendingDeltas []pendingDelta
	pendingKicks  []string
	kickSet       map[string]struct{}
	// touchedUserIDs and touchedAllUsers collect what the undrained user
	// events named, for MailboxState.
	touchedUserIDs  map[int]struct{}
	touchedAllUsers bool
	notifyCh        chan struct{}
}

type pendingDelta struct {
	gen    uint64
	action string
	users  []model.UserSpec
}

func NewNodeMailbox() *NodeMailbox {
	return &NodeMailbox{notifyCh: make(chan struct{}, 1)}
}

func (m *NodeMailbox) MarkReady() {
	m.mu.Lock()
	m.ready = true
	m.mu.Unlock()
	m.notify()
}

// SeedBaseline initializes the mailbox with the REST-derived baseline so that
// subsequent delta events can be applied incrementally instead of triggering
// a full REST reconciliation.
func (m *NodeMailbox) SeedBaseline(users []model.UserSpec, config *model.NodeSpec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if users != nil && !m.hasFullUserState {
		m.users = cloneUsers(users)
		m.hasFullUserState = true
	}
	if config != nil && m.config == nil {
		m.config = config.Clone()
	}
}

// Reserve assigns the receive order before a translator can block.
func (m *NodeMailbox) Reserve(kind EventType) uint64 {
	return m.received.reserve(kind)
}

func (m *NodeMailbox) initialConfigGeneration() uint64 {
	return m.received.config.Load()
}

// CommitConfig retires only fields accepted from REST. A zero boundary
// leaves the corresponding field untouched (304, rejection, or no pushes).
func (m *NodeMailbox) CommitConfig(core, policy uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.commitConfigLocked(core, policy)
}

func (m *NodeMailbox) commitConfigLocked(core, policy uint64) {
	if core != 0 && core >= m.fullConfigGen {
		m.fullConfigGen = core
		m.dirtyConfig = false
	}
	// A REST policy may supersede a fallback without superseding the
	// still-pending enable received after its request began.
	if policy != 0 && policy >= m.enable.DisableReceived {
		m.enable.Disable, m.enable.DisableReceived = nil, 0
	}
	if policy != 0 && policy >= m.policyGen {
		m.enable = PendingEnable{}
		m.policyGen = policy
		m.dirtyPolicy = false
		m.policy = nil
		m.reset = nil
	}
}

func (m *NodeMailbox) beginInitialUsers() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadingUsers = true
	m.initialOverflow = false
	// These precede the request. The folded list is retained until the REST
	// result succeeds, but its replay log cannot consume this request's budget.
	m.pendingDeltas = nil
	return m.received.users.Load()
}

// seedInitial merges only events accepted after the corresponding request
// started. Fold them before the first Start, not afterwards: even a transient
// grant of an already revoked credential is unsafe. Leave independent kicks,
// devices and reconciliation requests for the service's first drain.
func (m *NodeMailbox) seedInitial(b *Bootstrap, cfgSeq, userSeq uint64) (bool, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadingUsers = false
	if m.initialOverflow {
		return false, false, errors.New("machine initial user replay overflow; fresh snapshot required")
	}
	policy := b.Config.DeviceLimitPolicy
	restEnable := policy != nil && policy.Enforce && !policy.Invalid
	policySeq := cfgSeq
	if policy != nil && (policy.Invalid || restEnable) {
		// A malformed policy has no receipt. An enable is conditional
		// until Service checks its original core, even if WS replaces it.
		policySeq = 0
	}
	m.commitConfigLocked(cfgSeq, policySeq)
	usePush := m.dirtyPolicy && (!restEnable || m.policyGen > cfgSeq)
	newerConfig := m.dirtyConfig || usePush
	if usePush {
		b.Enable = m.enable
		if b.Enable.Source != nil {
			if restEnable && b.Enable.DisableReceived <= cfgSeq {
				b.priorRESTEnable = b.Config.Clone()
			} else if b.Enable.Disable == nil && (policy == nil || !policy.Invalid && !policy.Enforce) {
				b.Enable.Disable = &PolicyReset{Policy: policy}
			}
		}
		policy = m.policy
	} else if restEnable {
		b.Enable = m.enable
		b.Enable.Source = b.Config.Clone()
		b.restEnableReceived = cfgSeq
	}
	if m.dirtyConfig {
		b.Config = m.config.Clone()
	}
	b.Config.DeviceLimitPolicy = policy
	m.config = b.Config.Clone()
	m.enable = PendingEnable{}
	m.dirtyConfig = false
	m.dirtyPolicy = false
	m.policy = nil
	m.reset = nil

	newerUsers := m.replaceBaselineLocked(b.Users, userSeq)
	b.Users = cloneUserState(m.users)
	m.clearUserEventsLocked()
	return newerConfig, newerUsers, nil
}

func (m *NodeMailbox) clearUserEventsLocked() {
	m.dirtyUsers = false
	m.pendingFullUsers = false
	m.pendingDeltas = nil
	m.touchedUserIDs = nil
	m.touchedAllUsers = false
}

// UserGeneration returns the number of user events received so far. A pull
// records it before reading the panel and passes it to ReplaceBaseline.
func (m *NodeMailbox) UserGeneration() uint64 {
	return m.received.users.Load()
}

// ReplaceBaseline installs the user list the service just applied from a REST
// pull that started at user generation since. Deltas are folded into the
// mailbox's own list and drained as a full snapshot, so without this
// REST-only changes (expiry, a missed push) would be undone by the next
// delta.
//
// Undrained events received before the pull started are older than the
// pulled list and are dropped; when only those were pending, nothing is left
// to drain. Undrained events received during the pull may
// be newer, so deltas among them are replayed on top of the new baseline and
// a full snapshot among them is kept as is. Either way the next drain may
// differ from the pulled list, so ReplaceBaseline then returns true and the
// caller re-pulls to settle it.
func (m *NodeMailbox) ReplaceBaseline(users []model.UserSpec, since uint64) bool {
	if users == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.replaceBaselineLocked(users, since)
}

func (m *NodeMailbox) replaceBaselineLocked(users []model.UserSpec, since uint64) bool {
	m.userGen = max(m.userGen, since)
	if m.pendingFullUsers && m.fullUsersGen > since {
		return true
	}
	baseline := cloneUserState(users)
	kept := m.pendingDeltas[:0]
	// Only the kept deltas still count as touching users; the service already
	// applied the pulled list, which supersedes the dropped events.
	m.touchedUserIDs = nil
	m.touchedAllUsers = false
	for _, delta := range m.pendingDeltas {
		if delta.gen <= since {
			continue
		}
		applyUserDelta(&baseline, delta.action, delta.users)
		kept = append(kept, delta)
		if m.touchedUserIDs == nil {
			m.touchedUserIDs = make(map[int]struct{}, len(delta.users))
		}
		for _, user := range delta.users {
			m.touchedUserIDs[user.ID] = struct{}{}
		}
	}
	m.pendingDeltas = kept
	m.pendingFullUsers = false
	m.users = baseline
	m.hasFullUserState = true
	if len(kept) == 0 {
		// The service already applied this list: nothing left to drain.
		m.dirtyUsers = false
	}
	return len(kept) > 0
}

func (m *NodeMailbox) Apply(event Event) {
	m.mu.Lock()
	// The old reader can finish translating after its successor has already
	// published a newer snapshot. Check the fence under the same commit lock.
	if event.Type != EventSyncUserKick && event.IsCurrent != nil && !event.IsCurrent() {
		m.mu.Unlock()
		return
	}
	if event.Received == 0 {
		event.Received = m.Reserve(event.Type)
	}
	changed := false

	switch event.Type {
	case EventSyncUserKick:
		if _, exists := m.kickSet[event.KickUUID]; event.KickUUID != "" && !exists {
			if m.kickSet == nil {
				m.kickSet = make(map[string]struct{})
			}
			m.kickSet[event.KickUUID] = struct{}{}
			m.pendingKicks = append(m.pendingKicks, event.KickUUID)
			changed = true
		}
	case EventSyncConfig:
		if event.Reset != nil {
			if event.Received > m.policyGen {
				m.storePolicyLocked(event.Received, event.Reset.Policy, nil)
				m.reset = &PolicyReset{Policy: m.policy}
				m.needsReconcile = true
				changed = true
			}
		} else if event.Config != nil {
			// A completed REST core can already own exactly this receipt.
			// Retain the WS source itself if only its policy is still pending.
			var source *model.NodeSpec
			if event.Received > m.fullConfigGen {
				m.fullConfigGen = event.Received
				m.config = event.Config.Clone()
				source = m.config
				m.dirtyConfig = true
				changed = true
			}
			// Keep the last valid policy independent of a newer malformed field.
			if p := event.Config.DeviceLimitPolicy; event.Received > m.policyGen && (p == nil || !p.Invalid) {
				if source == nil && p != nil && p.Enforce {
					source = event.Config.Clone()
				}
				m.storePolicyLocked(event.Received, p, source)
				m.reset = nil
				changed = true
			}
		}
	case EventSyncUsers:
		if event.Users != nil && event.Received > m.userGen {
			m.userGen = event.Received
			m.initialOverflow = false
			m.users = cloneUsers(event.Users)
			m.dirtyUsers = true
			m.hasFullUserState = true
			m.pendingFullUsers = true
			m.fullUsersGen = m.userGen
			m.pendingDeltas = nil
			m.touchedAllUsers = true
			changed = true
		}
	case EventSyncDevices:
		if event.DeviceUsers != nil {
			m.deviceUsers = cloneDeviceUsers(event.DeviceUsers)
			m.dirtyDevices = true
			changed = true
		}
	case EventSyncUserDelta:
		if len(event.DeltaUsers) > 0 && event.Received > m.userGen {
			m.userGen = event.Received
			if !m.hasFullUserState && m.loadingUsers && (event.DeltaAction == "add" || event.DeltaAction == "remove") {
				// There is no earlier WS full list. Replay the delta on the REST
				// result rather than dropping a revocation from the request window.
				m.appendDeltaLocked(event)
				changed = true
			} else if !m.hasFullUserState {
				m.needsReconcile = true
				changed = true
			} else if !applyUserDelta(&m.users, event.DeltaAction, event.DeltaUsers) {
				m.needsReconcile = true
				changed = true
			} else {
				m.appendDeltaLocked(event)
				if m.touchedUserIDs == nil {
					m.touchedUserIDs = make(map[int]struct{}, len(event.DeltaUsers))
				}
				for _, user := range event.DeltaUsers {
					m.touchedUserIDs[user.ID] = struct{}{}
				}
				m.dirtyUsers = true
				changed = true
			}
		}
	}
	m.mu.Unlock()

	if changed {
		m.notify()
	}
}

func (m *NodeMailbox) storePolicyLocked(seq uint64, policy *model.DeviceLimitPolicy, source *model.NodeSpec) {
	if policy != nil {
		copied := *policy
		policy = &copied
	}
	if policy != nil && policy.Enforce {
		// The stored config is a private clone. Later frames replace the
		// pointer rather than editing this source in place.
		m.enable.Source = source
	} else {
		m.enable = PendingEnable{Disable: &PolicyReset{Policy: policy}, DisableReceived: seq}
	}
	m.policyGen, m.policy, m.dirtyPolicy = seq, policy, true
}

func (m *NodeMailbox) appendDeltaLocked(event Event) {
	m.pendingDeltas = append(m.pendingDeltas, pendingDelta{
		gen: m.userGen, action: event.DeltaAction, users: cloneUsers(event.DeltaUsers),
	})
	if len(m.pendingDeltas) <= 4096 {
		return
	}
	// A running mailbox already folded every revocation into its snapshot.
	// During Initial that snapshot might predate REST: fail closed if we
	// cannot replay it, unless a subsequent full push replaces the lost log.
	m.pendingDeltas = nil
	if m.loadingUsers {
		m.initialOverflow = true
	}
	m.pendingFullUsers = m.hasFullUserState
	m.fullUsersGen = m.userGen
	m.touchedAllUsers = true
	m.touchedUserIDs = nil
	m.needsReconcile = true
}

// RequestReconcile also works before the service registers its status channel.
func (m *NodeMailbox) RequestReconcile() {
	m.mu.Lock()
	m.needsReconcile = true
	m.mu.Unlock()
	m.notify()
}

func (m *NodeMailbox) notify() {
	select {
	case m.notifyCh <- struct{}{}:
	default:
	}
}

func (m *NodeMailbox) NotifyCh() <-chan struct{} { return m.notifyCh }

func (m *NodeMailbox) DrainIfReady() MailboxState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready {
		return MailboxState{}
	}
	state := MailboxState{NeedsReconcile: m.needsReconcile, Kicks: m.pendingKicks, Reset: m.reset}
	m.reset = nil
	m.pendingKicks = nil
	m.kickSet = nil
	if m.dirtyPolicy {
		state.PolicyReceived, state.Policy = m.policyGen, m.policy
		state.Enable, m.enable = m.enable, PendingEnable{}
		m.dirtyPolicy = false
		m.policy = nil
	}
	if m.dirtyConfig && m.config != nil {
		state.ConfigReceived = m.fullConfigGen
		state.Config = m.config.Clone()
		// A previously committed REST policy is never replaced by this core's
		// stale policy. PolicyReceived == 0 tells the consumer to keep its own.
		state.Config.DeviceLimitPolicy = state.Policy
		state.HasConfig = true
		m.dirtyConfig = false
	}
	if m.dirtyUsers {
		// A drained list is a full user state: an empty one means "no users"
		// and must stay non-nil, because the service ignores a nil list.
		state.Users = cloneUserState(m.users)
		state.HasUsers = true
		state.UsersReceived = m.userGen
		if m.pendingFullUsers {
			state.UserMarks = append(state.UserMarks, MailboxUserMark{Received: m.fullUsersGen, All: true})
		}
		for _, delta := range m.pendingDeltas {
			ids := make([]int, len(delta.users))
			for i, user := range delta.users {
				ids[i] = user.ID
			}
			state.UserMarks = append(state.UserMarks, MailboxUserMark{Received: delta.gen, IDs: ids})
		}
		state.TouchedAllUsers = m.touchedAllUsers
		for id := range m.touchedUserIDs {
			state.TouchedUserIDs = append(state.TouchedUserIDs, id)
		}
		m.clearUserEventsLocked()
	}
	if m.dirtyDevices && m.deviceUsers != nil {
		state.DeviceUsers = cloneDeviceUsers(m.deviceUsers)
		state.HasDevices = true
		m.dirtyDevices = false
	}
	m.needsReconcile = false
	return state
}

func cloneUsers(users []model.UserSpec) []model.UserSpec {
	if users == nil {
		return nil
	}
	cloned := make([]model.UserSpec, len(users))
	copy(cloned, users)
	return cloned
}

// cloneUserState copies a full user list, returning an empty non-nil slice
// for an empty or nil one.
func cloneUserState(users []model.UserSpec) []model.UserSpec {
	if users == nil {
		return []model.UserSpec{}
	}
	return cloneUsers(users)
}

func cloneDeviceUsers(devices map[int][]string) map[int][]string {
	if devices == nil {
		return nil
	}
	cloned := make(map[int][]string, len(devices))
	for uid, ips := range devices {
		dup := make([]string, len(ips))
		copy(dup, ips)
		cloned[uid] = dup
	}
	return cloned
}

// applyUserDelta folds a delta into a full user list. The result is never
// nil: removing the last user leaves an empty list, which still means "no
// users" to the service, while nil means "no user state".
func applyUserDelta(users *[]model.UserSpec, action string, delta []model.UserSpec) bool {
	current := cloneUserState(*users)
	index := make(map[int]int, len(current))
	for i, user := range current {
		index[user.ID] = i
	}

	switch action {
	case "add":
		for _, user := range delta {
			if idx, ok := index[user.ID]; ok {
				current[idx] = user
				continue
			}
			index[user.ID] = len(current)
			current = append(current, user)
		}
	case "remove":
		removeIDs := make(map[int]struct{}, len(delta))
		for _, user := range delta {
			removeIDs[user.ID] = struct{}{}
		}
		filtered := current[:0]
		for _, user := range current {
			if _, ok := removeIDs[user.ID]; ok {
				continue
			}
			filtered = append(filtered, user)
		}
		current = append(make([]model.UserSpec, 0, len(filtered)), filtered...)
	default:
		return false
	}

	*users = current
	return true
}
