package xray

import (
	"sync"
	"sync/atomic"
	"time"

	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"

	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

const (
	generationDrainTimeout = 5 * time.Minute
	// The process has 15 seconds, including an independent 8s report.
	shutdownCopyBudget = drainTimeout + time.Second
)

// The task overlay observes each goroutine before launch, including
// detached outbound tasks that can outlive both the link and task.Run.
type copyObserver struct {
	generation *atomic.Int64
	tasks      atomic.Int64
}

func (o *copyObserver) TaskStarted()  { o.generation.Add(1); o.tasks.Add(1) }
func (o *copyObserver) TaskFinished() { o.tasks.Add(-1); o.generation.Add(-1) }

// Retain names through each user's final poll. Counter objects belong to
// this generation's core, never a subsequent instance.
type statsKeys map[int][2]string

func (keys statsKeys) add(users []model.UserSpec) {
	for _, u := range users {
		if _, ok := keys[u.ID]; !ok {
			prefix := "user>>>" + userEmail(u.ID) + ">>>traffic>>>"
			keys[u.ID] = [2]string{prefix + "uplink", prefix + "downlink"}
		}
	}
}

type sharedRealityGeneration struct {
	instance   *xrayCore.Instance
	dispatcher *LimitDispatcher
	runtime    *sharedRealityRuntime
	users      statsKeys
	deadline   time.Time
	closeOnce  sync.Once
	shutdown   atomic.Pointer[time.Time]
}

// Transfer the complete counter index to the retired instance. Both ordinary
// and shared generations stay visible to polling and revocation until closed.
func (x *Xray) detachGenerationLocked() *sharedRealityGeneration {
	if x.instance == nil {
		return nil
	}
	g := &sharedRealityGeneration{
		instance: x.instance, dispatcher: x.limitDispatcher, runtime: x.sharedRuntime,
		users: x.statsUsers, deadline: time.Now().Add(generationDrainTimeout),
	}
	if x.sharedRealityLedgerEnabled() || g.dispatcher == nil {
		x.sharedRetired = append(x.sharedRetired, g)
	} else {
		if x.drainingLDs == nil {
			x.drainingLDs = make(map[*LimitDispatcher]*sharedRealityGeneration)
		}
		x.drainingLDs[g.dispatcher] = g
	}
	x.instance, x.limitDispatcher, x.sharedRuntime, x.statsUsers = nil, nil, nil, nil
	return g
}

func (x *Xray) collectStatsLocked(instance *xrayCore.Instance, users statsKeys) {
	if instance == nil {
		return
	}
	manager, ok := instance.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok {
		return
	}
	for id, keys := range users {
		cumulative := x.cumTraffic[id]
		for i, key := range keys {
			if counter := manager.GetCounter(key); counter != nil {
				cumulative[i] += counter.Set(0)
			}
		}
		if cumulative[0] > 0 || cumulative[1] > 0 {
			x.cumTraffic[id] = cumulative
		}
	}
}

// Called under x.mu. Decide which keys may be retired BEFORE harvesting:
// an Add followed by TaskFinished might otherwise fall between the poll
// and a subsequent idle check.
func (x *Xray) idleStatsLocked() []int {
	d := x.limitDispatcher
	if x.instance == nil || d == nil || x.sharedRealityLedgerEnabled() || len(x.statsUsers) <= len(x.users) {
		return nil
	}
	authorized := make(map[int]bool, len(x.users))
	for _, u := range x.users {
		authorized[u.ID] = true
	}
	var idle []int
	d.mu.Lock()
	defer d.mu.Unlock()
	for uid := range x.statsUsers {
		if authorized[uid] || d.identities[uid].uuid != "" || len(d.links[userEmail(uid)]) != 0 {
			continue
		}
		if observer := d.copies[uid]; observer != nil && observer.tasks.Load() != 0 {
			continue
		}
		delete(d.copies, uid)
		idle = append(idle, uid)
	}
	return idle
}

func (x *Xray) aggregateStatsLocked() map[int][2]int64 {
	idle := x.idleStatsLocked()
	x.collectStatsLocked(x.instance, x.statsUsers)
	if len(idle) > 0 {
		manager, _ := x.instance.GetFeature(stats.ManagerType()).(stats.Manager)
		for _, id := range idle {
			if manager != nil {
				for _, key := range x.statsUsers[id] {
					_ = manager.UnregisterCounter(key)
				}
			}
			delete(x.statsUsers, id)
		}
	}
	for _, g := range x.sharedRetired {
		x.collectStatsLocked(g.instance, g.users)
	}
	for _, g := range x.drainingLDs {
		x.collectStatsLocked(g.instance, g.users)
	}
	traffic := make(map[int][2]int64, len(x.cumTraffic))
	for id, total := range x.cumTraffic {
		traffic[id] = total
		// Retain the stopped ledger for repeatable final reads. During a
		// running generation, report the last total before emitting one
		// explicit zero baseline, so a fast re-add cannot lose its prefix.
		if x.instance == nil || x.sharedRealityLedgerEnabled() || x.hasStatsSourceLocked(id) {
			delete(x.retiring, id)
			continue
		}
		if last, ok := x.retiring[id]; ok && last == total {
			traffic[id] = [2]int64{}
			delete(x.cumTraffic, id)
			delete(x.retiring, id)
		} else {
			if x.retiring == nil {
				x.retiring = make(map[int][2]int64)
			}
			x.retiring[id] = total
		}
	}
	return traffic
}

func (x *Xray) hasStatsSourceLocked(id int) bool {
	if _, ok := x.statsUsers[id]; ok {
		return true
	}
	for _, g := range x.drainingLDs {
		if _, ok := g.users[id]; ok {
			return true
		}
	}
	for _, g := range x.sharedRetired {
		if _, ok := g.users[id]; ok {
			return true
		}
	}
	return false
}

func (g *sharedRealityGeneration) pendingWork() int {
	var n int
	if g.runtime != nil {
		n = g.runtime.pendingWork()
	}
	if g.dispatcher != nil {
		n += int(g.dispatcher.pending.Load())
	}
	return n
}

func (g *sharedRealityGeneration) waitCopies(graceful bool) {
	deadline := g.deadline
	if graceful {
		deadline = deadline.Add(-shutdownCopyBudget)
	}
	for {
		if end := g.shutdown.Load(); end != nil {
			if graceful {
				return
			}
			if end.Before(deadline) {
				deadline = *end
			}
		}
		if !time.Now().Before(deadline) {
			return
		}
		if g.pendingWork() == 0 && (!graceful || g.dispatcher == nil || g.dispatcher.connCount.Load() == 0) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (x *Xray) retireSharedReality(g *sharedRealityGeneration) {
	g.waitCopies(true)
	x.finishSharedRealityGeneration(g)
}

func (x *Xray) finishSharedRealityGeneration(g *sharedRealityGeneration) {
	g.closeOnce.Do(func() {
		if g.runtime != nil {
			g.runtime.disableAndCloseConnections()
		}
		if g.dispatcher != nil {
			g.dispatcher.ResetConns()
		}
		g.waitCopies(false)
		if pending := g.pendingWork(); pending > 0 {
			nlog.Core().Warn("xray: native copy drain timeout", "pending", pending, "shared", g.runtime != nil)
		}
		x.mu.Lock()
		x.collectStatsLocked(g.instance, g.users)
		delete(x.drainingLDs, g.dispatcher)
		for i, candidate := range x.sharedRetired {
			if candidate == g {
				x.sharedRetired = append(x.sharedRetired[:i], x.sharedRetired[i+1:]...)
				break
			}
		}
		x.mu.Unlock()
		g.instance.Close()
	})
}

func (x *Xray) stopGenerations() {
	deadline := time.Now().Add(shutdownCopyBudget)
	x.running.Store(false)
	x.mu.Lock()
	x.detachGenerationLocked()
	x.discardStagedUsers(x.users)
	x.users = nil
	x.owners = authOwners{}
	generations := append([]*sharedRealityGeneration(nil), x.sharedRetired...)
	for _, g := range x.drainingLDs {
		generations = append(generations, g)
	}
	for _, g := range generations {
		g.shutdown.Store(&deadline)
	}
	x.mu.Unlock()
	// Cancel all generations before joining any one of them.
	for _, g := range generations {
		if g.dispatcher != nil {
			g.dispatcher.ResetConns()
		}
		if g.runtime != nil {
			if g.runtime.lease != nil {
				g.runtime.lease.Close()
			}
			g.runtime.disableAndCloseConnections()
		}
	}
	for _, g := range generations {
		x.finishSharedRealityGeneration(g)
	}
}
