package model

import "github.com/cedar2025/xboard-node/internal/panel"

// DeviceLimitPolicy is an immutable snapshot of the validated wire policy.
type DeviceLimitPolicy panel.DeviceLimitPolicy

// CanonicalHash uses the same six ordered fields as validation on receipt.
// Keep one encoder because the panel adapter cannot import the model package.
func (p DeviceLimitPolicy) CanonicalHash() string {
	return panel.DeviceLimitPolicy(p).CanonicalHash()
}

// EffectiveLimit returns the allowed number of different active IPs. Zero
// means observation only. Existing IPs never consume a second slot.
func EffectiveLimit(userDeviceLimit int, p *DeviceLimitPolicy) int {
	if p == nil || p.Invalid || !p.Enforce {
		return 0
	}
	switch p.TriggerMode {
	case "plan_grace":
		if userDeviceLimit <= 0 {
			return 0
		}
		return max(userDeviceLimit+max(0, p.Grace), max(0, p.MinTrigger))
	case "fixed":
		if userDeviceLimit <= 0 && !p.ApplyToUnlimited || p.FixedThreshold < 1 {
			return 0
		}
		return p.FixedThreshold
	default:
		return 0
	}
}
