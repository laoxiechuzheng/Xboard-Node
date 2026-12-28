package controlplane

import (
	"context"

	"github.com/cedar2025/xboard-node/internal/model"
)

type EventType string

const (
	EventSyncUserKick  EventType = "sync.user.kick"
	EventSyncConfig    EventType = "sync.config"
	EventSyncUsers     EventType = "sync.users"
	EventSyncUserDelta EventType = "sync.user.delta"
	EventSyncDevices   EventType = "sync.devices"
)

// PolicyReset carries only a validated disable or rollback when a complete
// config could not be applied. Nil Reset means there was no such signal;
// a non-nil Reset with nil Policy means an older panel omitted the field.
type PolicyReset struct {
	Policy *model.DeviceLimitPolicy
}

type Event struct {
	// Received is the per-stream sequence reserved by the push
	// client before translation. Once accepted, a later EOF must not revoke
	// the event. Only a newer committed snapshot can supersede it.
	Received uint64
	// IsCurrent guards uncommitted callbacks, including machine mailbox
	// updates. Commands such as kicks are independent of the connection.
	IsCurrent   func() bool
	Reset       *PolicyReset
	KickUUID    string
	KickUserID  int
	Type        EventType
	Config      *model.NodeSpec
	Users       []model.UserSpec
	DeltaAction string
	DeltaUsers  []model.UserSpec
	DeviceUsers map[int][]string
}

type StatusChange struct {
	Connected   bool
	NeedsResync bool
}

type APIMetrics struct {
	Success uint64
	Failure uint64
}

// PendingEnable keeps a coalesced enable tied to its original core until
// Service can check that core. Only a verified enable supersedes a disable.
type PendingEnable struct {
	Source          *model.NodeSpec
	Disable         *PolicyReset
	DisableReceived uint64
}

type Bootstrap struct {
	Enable       PendingEnable
	PushInterval int
	PullInterval int
	Push         PushClient
	Config       *model.NodeSpec
	Users        []model.UserSpec
	Mailbox      *NodeMailbox

	// A later WS enable can fail runtime validation. Keep the REST
	// candidate behind it unless a newer disable has already retired it.
	priorRESTEnable    *model.NodeSpec
	restEnableReceived uint64
}

// ResolveEnable checks each candidate with its own immutable source core,
// outside the mailbox lock and before the first admission. A rejected
// candidate must not consume an earlier pending disable.
func (b *Bootstrap) ResolveEnable(reject func(PendingEnable) bool) {
	if b.Enable.Source == nil {
		return
	}
	candidate := b.Enable
	if reject(candidate) {
		candidate = PendingEnable{Source: b.priorRESTEnable}
		if candidate.Source == nil || reject(candidate) {
			b.Config.DeviceLimitPolicy = nil
			if off := b.Enable.Disable; off != nil {
				b.Config.DeviceLimitPolicy = off.Policy
			}
			return
		}
	}
	b.Config.DeviceLimitPolicy = candidate.Source.DeviceLimitPolicy
	if b.Mailbox != nil && b.restEnableReceived != 0 {
		b.Mailbox.CommitConfig(0, b.restEnableReceived)
	}
}

type Snapshot struct {
	// WS reception boundaries sampled before the corresponding REST
	// requests. Only a full, accepted result supersedes preceding pushes.
	ConfigReceived, UsersReceived uint64
	// Reset can also accompany a Poll error after a successful config read.
	Reset  *PolicyReset
	Config *model.NodeSpec
	Users  []model.UserSpec
	// ConfigErr is set when the source returned a config it could not
	// normalize. Config is then nil, Users are still valid and must be
	// applied, and the next Poll fetches the config in full again.
	ConfigErr error
}

type ReportPayload struct {
	Traffic map[int][2]int64
	Alive   map[int][]string
	Online  map[int]int
	CPU     float64
	Mem     [2]uint64
	Swap    [2]uint64
	Disk    [2]uint64
	Metrics map[string]interface{}
}

type PushClient interface {
	Run(ctx context.Context)
	IsConnected() bool
	SendDeviceReport(devices map[int][]string)
}

type Source interface {
	Initial(ctx context.Context, metricsFn func() map[string]interface{}, events chan<- Event, statuses chan<- StatusChange) (Bootstrap, error)
	Poll(ctx context.Context) (Snapshot, error)
	Discover(ctx context.Context, metricsFn func() map[string]interface{}, events chan<- Event, statuses chan<- StatusChange) (PushClient, error)
	Metrics() APIMetrics
	SupportsPolling() bool
	SupportsDiscovery() bool
	// InvalidateUserCache drops the cached users ETag so the next Poll returns
	// the full user list. Called after a pushed user event changed local state.
	// It must be safe to call concurrently with Poll.
	InvalidateUserCache()
	// InvalidateConfigCache drops the cached config ETag so the next Poll
	// returns the full config. Called when a pulled config was not applied.
	// It must be safe to call concurrently with Poll.
	InvalidateConfigCache()
}

// ContextSink is implemented by both network-backed sinks. In-process
// sinks that do no I/O can keep their original Report implementation.
type ContextSink interface {
	ReportContext(context.Context, ReportPayload) error
}

type Sink interface {
	Report(payload ReportPayload) error
	ReportDevices(push PushClient, devices map[int][]string)
	SupportsReporting() bool
	SupportsDeviceReports() bool
}

type ControlPlane interface {
	Source
	Sink
}
