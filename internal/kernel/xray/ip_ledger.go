package xray

import (
	"net/netip"
	"sync"
	"sync/atomic"
)

type admissionIdentity struct {
	uuid           string
	plan           int
	grant, version uint64
	plans          *atomic.Pointer[map[int]admissionIdentity] // only set on an in-flight copy
}

type devicePlanGate = func(uuid string, plan int) (limit int, hardCapMode bool, onReject func())
type deviceGate = func(uuid string) (limit int, hardCapMode bool, onReject func())

// All generations of one node share a UserIPLedger. Only the local drain
// count remains on LimitDispatcher.
type UserIPLedger struct {
	users    sync.Map // UID -> *ipReferences
	gate     atomic.Pointer[deviceGate]
	planGate atomic.Pointer[devicePlanGate]
}

type ipReferences struct {
	mu    sync.Mutex
	ips   map[string]int // nil marks an unlinked bucket
	links int
}

func normalizeSourceIP(addr string) string {
	if ip, err := netip.ParseAddr(addr); err == nil {
		return ip.Unmap().String()
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap().String()
	}
	return addr
}

// A reconnect that loaded the old bucket just before its last release
// must retry, never add a reference to an unlinked bucket.
func (l *UserIPLedger) lockUser(uid int) *ipReferences {
	for {
		v, ok := l.users.Load(uid)
		if !ok {
			v, _ = l.users.LoadOrStore(uid, &ipReferences{ips: make(map[string]int)})
		}
		refs := v.(*ipReferences)
		refs.mu.Lock()
		if refs.ips != nil {
			return refs
		}
		refs.mu.Unlock()
	}
}

func (i admissionIdentity) current(uid int) (admissionIdentity, bool) {
	if i.plans == nil {
		return i, true
	}
	snapshot := i.plans.Load()
	if snapshot == nil {
		return admissionIdentity{}, false
	}
	grant, ok := (*snapshot)[uid]
	return grant, ok && grant.grant == i.grant
}

// The policy read must fall inside a stable plan interval. Compare versions
// to catch a 1 -> 0 -> 1 ABA without taking d.mu under the user lock.
func (i admissionIdentity) checkPlan(uid int, gate devicePlanGate) (limit int, hard bool, reject func(), authorized bool) {
	current, ok := i.current(uid)
	for range 3 {
		if !ok {
			return 0, false, nil, false
		}
		limit, hard, reject = gate(i.uuid, current.plan)
		after, valid := i.current(uid)
		if valid && current.version == after.version {
			return limit, hard, reject, true
		}
		current, ok = after, valid
	}
	// Continuous plan changes need not stabilize within the retry budget.
	// Skip device penalties only if the original grant is still valid.
	return 0, false, nil, ok
}

func (l *UserIPLedger) unlockUser(uid int, refs *ipReferences) {
	if refs.links == 0 {
		l.users.Delete(uid)
		refs.ips = nil
	}
	refs.mu.Unlock()
}

func (l *UserIPLedger) admit(uid int, identity admissionIdentity, ip string, tcp bool, limit int) func() {
	refs := l.lockUser(uid)
	var hard bool
	var reject func()
	if gate := l.planGate.Load(); gate != nil {
		var authorized bool
		limit, hard, reject, authorized = identity.checkPlan(uid, *gate)
		if !authorized {
			l.unlockUser(uid, refs)
			return nil
		}
	} else if gate := l.gate.Load(); gate != nil {
		limit, hard, reject = (*gate)(identity.uuid)
	}
	if limit > 0 && refs.ips[ip] == 0 && len(refs.ips) >= limit {
		blocked := hard
		if !hard {
			// Preserve legacy lexicographic preference.
			ahead := 0
			for current := range refs.ips {
				if current < ip {
					ahead++
				}
			}
			blocked = ahead >= limit
		}
		if blocked {
			refs.mu.Unlock()
			if hard && reject != nil {
				reject()
			}
			return nil
		}
	}
	// UDP is checked and counted as a link, but never holds a TCP IP slot.
	if tcp {
		refs.ips[ip]++
	}
	refs.links++
	refs.mu.Unlock()
	return sync.OnceFunc(func() {
		refs.mu.Lock()
		if tcp {
			refs.ips[ip]--
			if refs.ips[ip] == 0 {
				delete(refs.ips, ip)
			}
		}
		refs.links--
		l.unlockUser(uid, refs)
	})
}

func (l *UserIPLedger) snapshot() (map[int]map[string]bool, int) {
	alive := make(map[int]map[string]bool)
	count := 0
	l.users.Range(func(key, value any) bool {
		uid, refs := key.(int), value.(*ipReferences)
		refs.mu.Lock()
		count += refs.links
		if uid > 0 && len(refs.ips) > 0 {
			ips := make(map[string]bool, len(refs.ips))
			for ip := range refs.ips {
				ips[ip] = true
			}
			alive[uid] = ips
		}
		refs.mu.Unlock()
		return true
	})
	return alive, count
}
