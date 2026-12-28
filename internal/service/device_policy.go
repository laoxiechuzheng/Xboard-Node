package service

import (
	"os"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/monitor"
)

type deviceGateSetter interface {
	SetDeviceGateFunc(fn func(uuid string) (limit int, hardCapMode bool, onReject func()))
}
type devicePlanGateSetter interface {
	SetDevicePlanGateFunc(fn func(uuid string, plan int) (limit int, hardCapMode bool, onReject func()))
}
type coreVersionProvider interface{ CoreVersion() string }

// ConfiguredCoreVersion is used by the shared machine handshake before
// dynamic node discovery has constructed any individual kernel instances.
func ConfiguredCoreVersion(core string) string {
	var impl any
	switch core {
	case "xray":
		impl = &xray.Xray{}
	case "singbox":
		impl = &singbox.SingBox{}
	}
	if provider, ok := impl.(coreVersionProvider); ok {
		return provider.CoreVersion()
	}
	return ""
}

type nodeIdentity struct {
	instanceID, hostname, agentVersion, coreType, coreVersion string
}

func (s *Service) initIdentity() {
	hostname, _ := os.Hostname()
	if r := []rune(hostname); len(r) > 64 {
		hostname = string(r[:64])
	}
	s.identity = nodeIdentity{instanceID: s.cfg.StableInstanceID(), hostname: hostname, agentVersion: s.cfg.AgentVersion, coreType: cfgKernelType(s.cfg)}
	if provider, ok := s.kernel.(coreVersionProvider); ok {
		s.identity.coreVersion = provider.CoreVersion()
	}
}

func samePolicy(a, b *model.DeviceLimitPolicy) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// Count a valid push even when it reaffirms the current value. Invalid
// fields leave the policy boundary untouched, independently of the core.
func (s *Service) pushPolicy(p *model.DeviceLimitPolicy, received uint64, seq uint64) bool {
	if received != 0 && received <= s.wsPolicyApplied {
		return false
	}
	if p == nil || !p.Invalid {
		if seq == 0 {
			seq = s.configEventSeq.Add(1)
		}
		s.policyPushSeq = seq
		s.wsPolicyApplied = max(s.wsPolicyApplied, received)
	}
	return s.applyDeviceLimitPolicy(p)
}

func (s *Service) applyPushedReset(reset *controlplane.PolicyReset, received uint64) {
	if reset != nil && (received == 0 || received > s.wsPolicyApplied) {
		s.pushPolicy(reset.Policy, received, 0)
		s.invalidateConfigCache()
	}
}

// Only an explicitly opted-in legacy node starts in this state. After the
// first remote policy, a missing field is a rollback to observation only.
var legacyPolicy = &model.DeviceLimitPolicy{TriggerMode: "legacy"}

func (s *Service) applyDeviceLimitPolicy(p *model.DeviceLimitPolicy) bool {
	current := s.devicePolicy.Load()
	if p == nil && current == legacyPolicy {
		return false
	}
	if p != nil && p.Invalid {
		if current != legacyPolicy {
			return false
		}
		p = nil
	}
	if samePolicy(current, p) {
		return false
	}
	if p != nil {
		snapshot := *p
		p = &snapshot
	}
	s.devicePolicy.Store(p)
	return true
}

func (s *Service) wireDeviceGate() {
	legacy := s.cfg.Kernel.DeviceLimitEnforce
	gate, ok := s.kernel.(deviceGateSetter)
	planGate, hasPlan := s.kernel.(devicePlanGateSetter)
	if !ok && !hasPlan {
		if legacy {
			s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
		}
		return
	}
	if legacy {
		s.devicePolicy.CompareAndSwap(nil, legacyPolicy)
	}
	s.rejectDevice = s.recordPolicyRejection
	if ok {
		gate.SetDeviceGateFunc(s.deviceGateFunc)
	}
	if hasPlan {
		planGate.SetDevicePlanGateFunc(s.devicePlanGateFunc)
	}
}

// Both inputs are immutable snapshots. This method runs inside the kernel
// admission lock and must not acquire service, limiter or tracker locks.
func (s *Service) deviceGateFunc(uuid string) (int, bool, func()) {
	return s.devicePlanGateFunc(uuid, s.deviceLimit(uuid))
}

// Xray pins the plan to the identity admitted by the dispatcher. A credential
// transfer can open admission before the service commits its UUID snapshot.
func (s *Service) devicePlanGateFunc(_ string, plan int) (int, bool, func()) {
	p := s.devicePolicy.Load()
	switch {
	case p == nil:
		return 0, false, nil
	case p == legacyPolicy:
		return plan, false, nil
	case !p.Enforce:
		return 0, true, nil
	}
	return model.EffectiveLimit(plan, p), true, s.rejectDevice
}

func (s *Service) recordPolicyRejection() { s.policyRejectedTotal.Add(1) }

// Called under a kernel per-user lock. The published index is never mutated.
func (s *Service) deviceLimit(uuid string) int {
	if limits := s.userDeviceLimits.Load(); limits != nil {
		return (*limits)[uuid]
	}
	return 0
}

// Old sessions may finish a write after a replacement has connected.
func (s *Service) ackWSStatus(total uint64) {
	for {
		prev := s.wsReportedTotal.Load()
		if total <= prev || s.wsReportedTotal.CompareAndSwap(prev, total) {
			return
		}
	}
}

func (s *Service) addTelemetry(m map[string]any, status monitor.Status, connected bool, cursor *atomic.Uint64) {
	id := s.identity
	m["instance_id"] = id.instanceID
	m["hostname"] = id.hostname
	m["agent_version"] = id.agentVersion
	m["core_type"] = id.coreType
	m["core_version"] = id.coreVersion
	m["ws_connected"] = connected
	m["online_users"] = m["active_users"]
	m["cpu_percent"] = status.CPU
	memPercent := 0.0
	if status.MemTotal > 0 {
		memPercent = float64(status.MemUsed) * 100 / float64(status.MemTotal)
	}
	m["mem_percent"] = memPercent
	m["mem_used_bytes"], m["mem_total_bytes"] = status.MemUsed, status.MemTotal
	m["swap_used_bytes"], m["swap_total_bytes"] = status.SwapUsed, status.SwapTotal
	m["disk_used_bytes"], m["disk_total_bytes"] = status.DiskUsed, status.DiskTotal
	m["uptime_seconds"] = status.Uptime
	m["updated_at"] = time.Now().Unix()
	m["kernel_status"] = s.kernelRunning.Load()
	p := s.devicePolicy.Load()
	m["applied_policy_hash"] = ""
	if p != nil {
		m["applied_policy_hash"] = p.PolicyHash
	}
	m["applied_policy_enforce"] = p != nil && p.Enforce
	// A retiring WS can briefly overlap its replacement. Never move the
	// channel cursor backwards or count the same rejection in both frames.
	for {
		prev := cursor.Load()
		total := s.policyRejectedTotal.Load()
		if cursor == &s.wsReportedTotal || cursor.CompareAndSwap(prev, total) {
			m["policy_rejected_delta"] = total - prev
			m["policy_rejected_total"] = total
			break
		}
	}
}
