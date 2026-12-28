package xray

import (
	"context"

	xrayDispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
)

// Vision enters DispatchLink in state 2. It can promote the inbound to
// state 1 (splice-ready) only after a downlink WriteMultiBuffer completes.
// Keep the guard in the same allocation as the existing close observer.
type visionTrackingWriter struct {
	closeTrackingWriter
	link    *transport.Link
	inbound *session.Inbound
}

func trackDownlink(ctx context.Context, link *transport.Link, onClose func()) *closeTrackingWriter {
	if _, ok := link.Writer.(*proxy.VisionWriter); ok {
		if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.CanSpliceCopy == 2 {
			w := &visionTrackingWriter{
				closeTrackingWriter: closeTrackingWriter{Writer: link.Writer, onClose: onClose},
				link:                link, inbound: inbound,
			}
			link.Writer = w
			return &w.closeTrackingWriter
		}
	}
	w := &closeTrackingWriter{Writer: link.Writer, onClose: onClose}
	link.Writer = w
	return w
}

func (w *visionTrackingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.link != nil {
		// The pinned core's WrapLink has now installed the actual outer
		// writer. Looking up the bucket before WrapLink would race a reset.
		// Splice uses inbound.Conn directly, bypassing *both* outer writers.
		// State 3 keeps Vision's own crypto/direct switch intact but forces
		// CopyRawConnIfExist to continue through the wrapped downlink.
		if limited, ok := w.link.Writer.(*xrayDispatcher.RateLimitWriter); ok && limited.Limiter != nil {
			w.inbound.CanSpliceCopy = 3
		}
		w.link = nil
		w.inbound = nil
	}
	return w.Writer.WriteMultiBuffer(mb)
}
