package xray

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
	_ "unsafe"

	xrayDispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/routing"
	hysteriaaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

// Access xray's internal config creator registry so we can replace the
// default dispatcher factory with ours. This runs AFTER xray's init()
// functions because our package imports xray (dependency order guarantee).
//
//go:linkname typeCreatorRegistry github.com/xtls/xray-core/common.typeCreatorRegistry
var typeCreatorRegistry map[reflect.Type]common.ConfigCreator

var origDispatcherFactory common.ConfigCreator

// globalLimitDispatcher is set when the factory creates a LimitDispatcher.
// The Xray kernel reads it to configure limits and get connections.
var globalLimitDispatcher atomic.Pointer[LimitDispatcher]

func init() {
	configType := reflect.TypeOf((*xrayDispatcher.Config)(nil))
	origDispatcherFactory = typeCreatorRegistry[configType]
	typeCreatorRegistry[configType] = limitDispatcherFactory
}

func limitDispatcherFactory(ctx context.Context, config interface{}) (interface{}, error) {
	orig, err := origDispatcherFactory(ctx, config)
	if err != nil {
		return nil, err
	}
	inner, ok := orig.(routing.Dispatcher)
	if !ok {
		return orig, nil
	}
	ld := &LimitDispatcher{
		inner:     orig,
		innerDisp: inner,
		ledger:    new(UserIPLedger),
		links:     make(map[string]map[*liveLink]struct{}),
	}
	globalLimitDispatcher.Store(ld)
	nlog.Core().Debug("xray: limit dispatcher installed")
	return ld, nil
}

// LimitDispatcher wraps xray's DefaultDispatcher to enforce per-user
// admission checks before a request is dispatched into xray-core.
//
// It is limited to gate-keeping and connection lifecycle bookkeeping: it
// wraps a link's Writer to observe close and, for Dispatch links, the
// downlink *pipe.Reader to observe its end (see downlinkReader, which keeps
// the pipe interface mux/XUDP relies on).
//
// It is also where removed users are cut off: every dispatch of a user that
// is not (or no longer) in the configured user set is refused — this covers
// new mux/XUDP sub-streams of a session that authenticated before the
// removal — and UpdateLimits interrupts the live links of users it drops.
type LimitDispatcher struct {
	inner     interface{}        // original DefaultDispatcher (Feature + Dispatcher)
	innerDisp routing.Dispatcher // same object, typed as Dispatcher

	mu           sync.RWMutex
	ledger       *UserIPLedger
	identities   map[int]admissionIdentity                 // immutable after publication
	publication  uint64                                    // sequence under mu, shared by all changes in one install
	userPlans    atomic.Pointer[map[int]admissionIdentity] // lock-free lookup inside the UID lock
	closed       bool
	deviceLimits map[string]int                    // email → max devices
	emailToUID   map[string]int                    // email → panel user ID; nil until configured
	credentials  map[string]string                 // email → credential the user must present (see credentialFor)
	credentialOf func(uuid string) string          // panel UUID → credential, for CloseUUID; nil means normalizeCredential
	links        map[string]map[*liveLink]struct{} // email → live dispatched links
	audit        *auditLogger

	connCount atomic.Int64          // this generation only, for draining
	copies    map[int]*copyObserver // guarded by mu, includes recently removed users
	pending   atomic.Int64
}

// ─── routing.Dispatcher ──────────────────────────────────────────────────────

func (d *LimitDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	id, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return nil, err
	}

	if id.copies != nil {
		defer id.copies.TaskFinished()
		ctx = context.WithValue(ctx, sharedRealityTaskKey, id.copies)
	}
	link, err := d.innerDisp.Dispatch(ctx, dest)
	if err != nil {
		if id.release != nil {
			id.release()
		}
		return nil, err
	}

	if id.email != "" {
		// The outbound side runs on its own goroutine behind pipes, so
		// interrupting this link's pipes is enough to tear it down.
		if d.trackLink(ctx, link, id, nil) == nil {
			return nil, errUserRevoked(id.email)
		}
		id.audit.record()
	}
	return link, nil
}

func (d *LimitDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	id, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return err
	}

	if id.email == "" {
		return d.innerDisp.DispatchLink(ctx, dest, link)
	}

	if id.copies != nil {
		defer id.copies.TaskFinished()
		ctx = context.WithValue(ctx, sharedRealityTaskKey, id.copies)
	}
	// A successful call may return before the asynchronous outbound finishes.
	// Do not defer cancel: XUDP outlives this call.
	ctx, cancel := context.WithCancel(ctx)
	live := d.trackLink(ctx, link, id, cancel)
	if live == nil {
		return errUserRevoked(id.email)
	}
	// Synchronous outbounds can block for the whole connection lifetime.
	id.audit.record()
	if err := d.innerDisp.DispatchLink(ctx, dest, link); err != nil {
		live.release()
		cancel()
		return err
	}
	return nil
}

// linkIdentity is the authenticated user of one dispatch.
type linkIdentity struct {
	email    string
	cred     string // credential the session authenticated with (see accountCredential), "" if unknown
	sourceIP string
	isTCP    bool
	release  func()
	audit    *acceptedAudit
	copies   *copyObserver
	grant    uint64
}

func errUserRevoked(email string) error {
	return errors.New("user " + email + " is not a current user of this node")
}

// identifyAndCheck extracts user identity from the session context, refuses
// users that are not (or no longer) current, enforces device limits, and
// returns the user's identity. Returns a non-nil error only when the
// connection should be rejected.
func (d *LimitDispatcher) identifyAndCheck(ctx context.Context, dest net.Destination) (linkIdentity, error) {
	si := session.InboundFromContext(ctx)
	if si == nil || si.User == nil || len(si.User.Email) == 0 {
		return linkIdentity{}, nil
	}
	id := linkIdentity{
		email:    si.User.Email,
		cred:     accountCredential(si.User.Account),
		sourceIP: normalizeSourceIP(si.Source.Address.IP().String()),
		isTCP:    dest.Network == net.Network_TCP,
	}

	// A mux/XUDP session authenticates once; its later sub-streams are only
	// stopped here once the user was removed or its UUID replaced.
	d.mu.RLock()
	admitted := d.admitsLocked(id.email, id.cred)
	ledger, uid, limit := d.ledger, d.emailToUID[id.email], d.deviceLimits[id.email]
	identity := d.identities[uid]
	id.grant = identity.grant
	if d.emailToUID != nil {
		identity.plans = &d.userPlans
	}
	logger := d.audit
	// A root reservation covers the gap between the authorization check
	// and task.Run registering native copies. Shared REALITY already
	// observes its entire Process call and all nested tasks.
	if admitted && ctx.Value(sharedRealityTaskKey) == nil {
		id.copies = d.copies[uid]
		if id.copies != nil {
			id.copies.TaskStarted()
		}
	}
	d.mu.RUnlock()
	if !admitted {
		nlog.Core().Debug("xray: refusing dispatch of removed user", "email", id.email)
		return linkIdentity{}, errUserRevoked(id.email)
	}

	id.audit = logger.snapshotUser(auditUser{ID: uid, UUID: identity.uuid}, id.sourceIP, dest)
	id.release = ledger.admit(uid, identity, id.sourceIP, id.isTCP, limit)
	if id.release == nil {
		if id.copies != nil {
			id.copies.TaskFinished()
		}
		if _, current := identity.current(uid); !current {
			return linkIdentity{}, errUserRevoked(id.email)
		}
		nlog.Core().Debug("xray: device limit exceeded", "email", id.email, "ip", id.sourceIP)
		return linkIdentity{}, errors.New("device limit exceeded for " + id.email)
	}
	return id, nil
}

// admitsLocked reports whether email, authenticated with cred, is a current
// user. Until the kernel configures the user set (emailToUID == nil) every
// user is admitted, so nothing is rejected during startup.
// Must be called with mu held.
func (d *LimitDispatcher) admitsLocked(email, cred string) bool {
	if d.closed {
		return false
	}
	if d.emailToUID == nil {
		return true
	}
	if _, ok := d.emailToUID[email]; !ok {
		return false
	}
	// The email is keyed by user ID and survives a UUID reset; the
	// credential tells the old UUID's sessions apart from the new one.
	if want := d.credentials[email]; want != "" && cred != "" && want != cred {
		return false
	}
	return true
}

// accountCredential returns the secret a session authenticated with, in the
// form credentialFor pins for the node's protocol: VLESS/VMess identify users
// by the UUID's bytes (normalised); Trojan, Shadowsocks and Hysteria by the
// exact configured string (for Shadowsocks 2022 the derived key, see
// ss2022UserKey). Other types (socks, http) return "" and are checked by
// email, plus the re-key sweep in UpdateLimits.
func accountCredential(account protocol.Account) string {
	switch a := account.(type) {
	case *vless.MemoryAccount:
		if a.ID != nil {
			return normalizeCredential(a.ID.String())
		}
	case *vmess.MemoryAccount:
		if a.ID != nil {
			return normalizeCredential(a.ID.String())
		}
	case *trojan.MemoryAccount:
		return a.Password
	case *shadowsocks.MemoryAccount:
		return a.Password
	case *ss2022.MemoryAccount:
		return base64.StdEncoding.EncodeToString(a.Key)
	case *hysteriaaccount.MemoryAccount:
		return a.Auth
	}
	return ""
}

// normalizeCredential maps a panel UUID to the form xray reports a VLESS or
// VMess ID in, so both sides of the comparison in admitsLocked agree.
func normalizeCredential(secret string) string {
	if id, err := uuid.ParseString(secret); err == nil {
		return id.String()
	}
	return secret
}

// liveLink is one dispatched link of an authenticated user.
type liveLink struct {
	reader buf.Reader
	writer *closeTrackingWriter
	cred   string
	cancel context.CancelFunc // DispatchLink only

	// open counts the ends (writer, and the downlink reader of a Dispatch
	// pipe link) that must finish before the link is released.
	open      atomic.Int32
	onRelease func()

	mu        sync.Mutex
	released  bool
	stopWatch func() bool // stops the context backstop registered by watch
}

// endOne records that one end of the link finished; the last one releases it.
func (l *liveLink) endOne() {
	if l.open.Add(-1) == 0 {
		l.release()
	}
}

// release runs onRelease exactly once, whichever comes first: the link's
// ends finishing, its context ending, or kill.
func (l *liveLink) release() {
	l.mu.Lock()
	// A synchronous error or kick must not return while a competing
	// context callback is still unregistering this link. All callers
	// release the dispatcher lock before invoking release or kill.
	defer l.mu.Unlock()
	if l.released {
		return
	}
	l.released = true
	stop := l.stopWatch
	l.stopWatch = nil
	if stop != nil {
		stop()
	}
	l.onRelease()
}

// watch releases the link when ctx ends. It is registered only after the
// link is indexed, so a context that is already done cannot release it
// before it is registered; the stop function is dropped once released.
func (l *liveLink) watch(ctx context.Context) {
	stop := context.AfterFunc(ctx, l.release)
	l.mu.Lock()
	if l.released {
		l.mu.Unlock()
		stop()
		return
	}
	l.stopWatch = stop
	l.mu.Unlock()
}

// kill tears the link down and releases it. It must be called without mu
// held: the release callback takes it.
func (l *liveLink) kill() {
	if l.cancel != nil {
		l.cancel()
	}
	l.writer.Interrupt()
	common.Interrupt(l.reader)
	l.release()
}

func killLinks(links []*liveLink) {
	for _, l := range links {
		l.kill()
	}
}

// trackLink records connection lifecycle so the dispatcher can release
// device-limit state when the link ends, and interrupt the link when its user
// is removed. It re-checks admission under the same lock UpdateLimits sweeps
// with, so a dispatch racing a removal cannot survive it; a link that is no
// longer admitted is torn down and nil is returned.
//
// A link stays indexed (and counted) until the first of:
//   - DispatchLink (cancel != nil): its Writer, the downlink to the client,
//     closes or is interrupted;
//   - Dispatch with a *pipe.Reader downlink: both the Writer (the uplink)
//     closed and the downlink ended, so a client that half-closed its upload
//     is still cut by a removal while its download runs;
//   - Dispatch with any other reader: its Writer closes;
//   - ctx ends: the inbound returned (the proxyman worker cancels the
//     per-connection context after Process), which also covers inbounds that
//     never close the Writer (SS2022's singbridge). XUDP links are dispatched
//     under a timeout-only context their outbound outlives, so they rely on
//     their ends only.
func (d *LimitDispatcher) trackLink(ctx context.Context, link *transport.Link, id linkIdentity, cancel context.CancelFunc) *liveLink {
	d.connCount.Add(1)

	live := &liveLink{cred: id.cred, cancel: cancel}
	live.onRelease = func() {
		d.unregisterLink(id.email, live)
		if id.release != nil {
			id.release()
		}
		d.connCount.Add(-1)
	}
	live.open.Store(1)
	live.writer = trackDownlink(ctx, link, live.endOne)
	if downlink, ok := link.Reader.(*pipe.Reader); ok && cancel == nil {
		live.open.Store(2)
		link.Reader = &downlinkReader{Reader: downlink, onDone: live.endOne}
	}
	live.reader = link.Reader

	d.mu.Lock()
	admitted := d.admitsLocked(id.email, id.cred)
	if id.grant != 0 && d.identities[d.emailToUID[id.email]].grant != id.grant {
		admitted = false
	}
	if admitted {
		if d.links == nil {
			d.links = make(map[string]map[*liveLink]struct{})
		}
		set := d.links[id.email]
		if set == nil {
			set = make(map[*liveLink]struct{})
			d.links[id.email] = set
		}
		set[live] = struct{}{}
	}
	d.mu.Unlock()
	if !admitted {
		live.kill()
		return nil
	}
	if !session.TimeoutOnlyFromContext(ctx) {
		live.watch(ctx)
	}
	return live
}

func (d *LimitDispatcher) unregisterLink(email string, live *liveLink) {
	d.mu.Lock()
	if set := d.links[email]; set != nil {
		delete(set, live)
		if len(set) == 0 {
			delete(d.links, email)
		}
	}
	d.mu.Unlock()
}

// collectRevokedLocked removes and returns the live links whose user is no
// longer admitted, and the credential-less links of rekeyed emails (see
// UpdateLimits). Must be called with mu held for writing.
func (d *LimitDispatcher) collectRevokedLocked(rekeyed map[string]bool) []*liveLink {
	var revoked []*liveLink
	for email, set := range d.links {
		for live := range set {
			if !d.admitsLocked(email, live.cred) || (live.cred == "" && rekeyed[email]) {
				revoked = append(revoked, live)
				delete(set, live)
			}
		}
		if len(set) == 0 {
			delete(d.links, email)
		}
	}
	return revoked
}

// CloseUUID interrupts every live link that authenticated with the panel
// UUID id, and returns how many it interrupted. It does not stop the user
// from connecting again; UpdateLimits without the user does that.
func (d *LimitDispatcher) CloseUUID(id string) int {
	d.mu.Lock()
	cred := normalizeCredential(id)
	if d.credentialOf != nil {
		cred = d.credentialOf(id)
	}
	email := ""
	if uid := d.emailToUID[id]; uid > 0 {
		email = userEmail(uid)
	}
	var victims []*liveLink
	for linkEmail, set := range d.links {
		for live := range set {
			// Links of account types without a known credential are
			// matched by the email of the user that owns the UUID now.
			if (live.cred != "" && live.cred == cred) || (live.cred == "" && email != "" && linkEmail == email) {
				victims = append(victims, live)
				delete(set, live)
			}
		}
		if len(set) == 0 {
			delete(d.links, linkEmail)
		}
	}
	d.mu.Unlock()
	killLinks(victims)
	return len(victims)
}

// ─── features.Feature (delegated) ───────────────────────────────────────────

func (d *LimitDispatcher) Type() interface{} { return routing.DispatcherType() }

func (d *LimitDispatcher) Start() error {
	if s, ok := d.inner.(interface{ Start() error }); ok {
		return s.Start()
	}
	return nil
}

func (d *LimitDispatcher) Close() error {
	d.ResetConns()
	if c, ok := d.inner.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

// ─── Limit management (called by Xray kernel) ──────────────────────────────

// UpdateLimits installs the current user set: emailToUID admits users,
// deviceLimits caps their devices and credentials (email → credential, see
// credentialFor) pins the credential each email must present. Live links of
// users that are no longer admitted — removed, or authenticated with a
// replaced UUID — are interrupted, and their new dispatches are refused from
// now on.
//
// Links whose account type exposes no credential cannot be told apart by
// it, so when an email's pinned credential changes they are cut as well: the
// kernel installs the new set after removing the old account and before
// adding the new one, so they belong to the old account.
func (d *LimitDispatcher) UpdateLimits(emailToUID map[string]int, deviceLimits map[string]int, credentials map[string]string) {
	identities := make(map[int]admissionIdentity, len(emailToUID)/2)
	for key, uid := range emailToUID {
		email := userEmail(uid)
		identity := identities[uid]
		identity.plan = deviceLimits[email]
		if key != email {
			identity.uuid = key
		}
		identities[uid] = identity
	}
	d.installUsers(emailToUID, deviceLimits, credentials, identities)
}

func (d *LimitDispatcher) installUsers(emailToUID map[string]int, deviceLimits map[string]int, credentials map[string]string, identities map[int]admissionIdentity) {
	d.mu.Lock()
	// The caller builds fresh maps for each install. A grant survives only
	// consecutive snapshots with the same owner. A plan version also
	// requires an unchanged limit, so an unrelated update cannot starve it.
	d.publication++
	for uid, next := range identities {
		next.grant, next.version = d.publication, d.publication
		if prev, ok := d.identities[uid]; ok && prev.uuid == next.uuid {
			next.grant = prev.grant
			if prev.plan == next.plan {
				next.version = prev.version
			}
		}
		identities[uid] = next
	}
	d.identities = identities
	if d.copies == nil {
		d.copies = make(map[int]*copyObserver, len(identities))
	}
	for _, uid := range emailToUID {
		if d.copies[uid] == nil {
			d.copies[uid] = &copyObserver{generation: &d.pending}
		}
	}
	var rekeyed map[string]bool
	for email, old := range d.credentials {
		if old != "" && credentials[email] != old {
			if rekeyed == nil {
				rekeyed = make(map[string]bool)
			}
			rekeyed[email] = true
		}
	}
	d.emailToUID = emailToUID
	d.deviceLimits = deviceLimits
	d.credentials = credentials
	// Publish the same immutable grant table under a fresh pointer on every
	// install. Never point at d.identities itself: it changes on the next swap.
	if !d.closed {
		d.userPlans.Store(&identities)
	}
	revoked := d.collectRevokedLocked(rekeyed)
	d.mu.Unlock()

	if len(revoked) > 0 {
		nlog.Core().Info("xray: interrupting connections of removed users", "connections", len(revoked))
		killLinks(revoked)
	}
}

// setCredentialFunc sets how CloseUUID maps a panel UUID to the credential
// its sessions present; the kernel sets it with the node's protocol.
func (d *LimitDispatcher) setCredentialFunc(credentialOf func(uuid string) string) {
	d.mu.Lock()
	d.credentialOf = credentialOf
	d.mu.Unlock()
}

func (d *LimitDispatcher) SetAuditLogger(a *auditLogger) {
	d.mu.Lock()
	d.audit = a
	d.mu.Unlock()
}

func (d *LimitDispatcher) auditLog() *auditLogger {
	d.mu.RLock()
	a := d.audit
	d.mu.RUnlock()
	return a
}

// Stop admission before detaching links. Releasing a retired generation must
// never erase another generation's references or reset a live atomic count.
func (d *LimitDispatcher) ResetConns() {
	d.mu.Lock()
	d.closed = true
	d.userPlans.Store(nil)
	victims := d.collectRevokedLocked(nil)
	d.mu.Unlock()
	killLinks(victims)
}

func (d *LimitDispatcher) GetConnectionState() (map[int]map[string]bool, int) {
	d.mu.RLock()
	ledger := d.ledger
	d.mu.RUnlock()
	return ledger.snapshot()
}

type closeTrackingWriter struct {
	buf.Writer
	onClose func()
	closed  atomic.Bool
}

func (w *closeTrackingWriter) Close() error {
	if w.closed.CompareAndSwap(false, true) {
		w.onClose()
	}
	return common.Close(w.Writer)
}

func (w *closeTrackingWriter) Interrupt() {
	if w.closed.CompareAndSwap(false, true) {
		w.onClose()
	}
	common.Interrupt(w.Writer)
}

// downlinkReader observes the end of a Dispatch link's downlink: the inbound
// reads the response from it until the outbound closes it, and interrupts it
// when the connection fails. It keeps the pipe's ReturnAnError/Recover, which
// mux uses to detach an XUDP session from its link (common/mux/session.go)
// without ending it: an error injected that way is passed through as is and
// does not count as the end.
type downlinkReader struct {
	*pipe.Reader
	onDone func()
	done   atomic.Bool
}

// injectedReadError marks an error injected through ReturnAnError while it
// travels through the pipe.
type injectedReadError struct{ err error }

func (e *injectedReadError) Error() string {
	if e.err == nil {
		return "injected read error"
	}
	return e.err.Error()
}

func (r *downlinkReader) finish() {
	if r.done.CompareAndSwap(false, true) {
		r.onDone()
	}
}

func (r *downlinkReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if err != nil {
		if injected, ok := err.(*injectedReadError); ok {
			return mb, injected.err
		}
		r.finish()
	}
	return mb, err
}

func (r *downlinkReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBufferTimeout(timeout)
	if err != nil && err != buf.ErrReadTimeout {
		r.finish()
	}
	return mb, err
}

func (r *downlinkReader) Interrupt() {
	r.Reader.Interrupt()
	r.finish()
}

func (r *downlinkReader) ReturnAnError(err error) {
	r.Reader.ReturnAnError(&injectedReadError{err: err})
}

func (r *downlinkReader) Recover() error {
	err := r.Reader.Recover()
	if injected, ok := err.(*injectedReadError); ok {
		return injected.err
	}
	return err
}
