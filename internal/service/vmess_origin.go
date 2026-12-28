package service

import (
	"errors"
	"strings"

	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
)

// The legacy sing-box VMess panel describes client-facing TLS even when
// nginx/CDN terminates it. Only a managed first configuration without a
// local certificate source can opt into this behavior. Never infer it from
// a certificate disappearing on an already configured listener.
func (s *Service) allowVMessOrigin(spec *model.NodeSpec) bool {
	if spec == nil || spec.Protocol != "vmess" || spec.TLS != 1 || spec.CertConfig != nil || spec.AutoTLS {
		return false
	}
	if s.cfg == nil || s.cfg.IsStandalone() || cfgKernelType(s.cfg) != "singbox" {
		return false
	}
	if !s.vmessOrigin && (s.lastConfig != nil || s.appliedState.Config != nil || s.kernel.IsRunning()) {
		return false
	}
	c := s.cfg.Cert
	mode := strings.ToLower(strings.TrimSpace(c.CertMode))
	return (mode == "" || mode == "none") && !c.AutoTLS &&
		c.CertFile == "" && c.KeyFile == "" && c.CertContent == "" && c.KeyContent == "" &&
		!cert.HasLocalPEM(c)
}

// Only managed content nodes without inline material may use a domain
// to identify a pair. Keep this interpretation on subsequent boots after
// migration. An explicit replacement or disable is never a lookup.
func (s *Service) pendingPanelContent(spec *model.NodeSpec) *config.CertConfig {
	if spec == nil || !RequiresCertificate(spec) {
		return nil
	}
	cfg := s.cfg.Cert
	if !strings.EqualFold(strings.TrimSpace(cfg.CertMode), "content") || cfg.PEMDir() == cfg.CertDir ||
		cfg.CertContent != "" || cfg.KeyContent != "" || (!s.cert.AwaitingContent() && !s.cert.HasCert()) {
		return nil
	}
	domain := spec.Domain
	if c := spec.CertConfig; c != nil {
		mode := strings.ToLower(strings.TrimSpace(c.CertMode))
		if (mode != "" && mode != "content") || c.CertContent != "" || c.KeyContent != "" || c.CertFile != "" || c.KeyFile != "" {
			return nil
		}
		domain = c.Domain
	}
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil
	}
	cfg.Domain = domain
	return &cfg
}

// Validate the listener side without mutating the panel snapshot or its hash.
// With no PEM sing-box already renders this mode as a plaintext origin.
func (s *Service) validateServiceConfig(spec *model.NodeSpec) error {
	origin, err := s.checkServiceConfig(spec)
	s.vmessOrigin = origin
	return err
}

// Policy-only receipts can outlive their original core. Check the source
// without changing eligibility or touching the running listener.
func (s *Service) checkServiceConfig(spec *model.NodeSpec) (bool, error) {
	material := s.cert.TLSCert()
	if s.cert.AwaitingContent() {
		if !RequiresCertificate(spec) {
			return false, errors.New("content mode requires a TLS listener")
		}
		if recovered := s.pendingPanelContent(spec); recovered != nil {
			var err error
			material, err = s.cert.CheckContentDomain(recovered.Domain)
			if err != nil {
				return false, err
			}
		}
	}
	eligible := s.vmessOrigin
	// A rejected certificate candidate must not retire the previous origin.
	// A real local pair, or a successful switch away from it, ends eligibility.
	running := s.appliedState.Config
	if material.HasCert() || running != nil && (running.Protocol != "vmess" || running.TLS != 1 || running.CertConfig != nil) {
		eligible = false
	}
	if spec != nil && spec.Protocol == "vmess" && spec.TLS == 0 && running != nil && running.Protocol == "vmess" && running.TLS == 1 && !eligible {
		return eligible, errors.New("refusing to downgrade a local VMess TLS listener")
	}
	origin := !material.HasCert() && (eligible || running == nil) && s.allowVMessOrigin(spec)
	local := spec
	if origin {
		copy := *spec
		copy.TLS = 0
		local = &copy
	}
	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), local, material); err != nil {
		return eligible, err
	}
	return eligible || origin, nil
}
