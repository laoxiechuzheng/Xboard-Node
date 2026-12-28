package service

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/model"
	tuicUUID "github.com/gofrs/uuid/v5"
	googleUUID "github.com/google/uuid"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
)

// ValidateStandaloneRuntime validates only locally knowable inputs. The
// caller checks the selected certificate source separately, without starting
// a certificate manager or binding the prospective listener.
func ValidateStandaloneRuntime(spec *model.NodeSpec, kernelType string) error {
	var supported []string
	switch kernelType {
	case "xray":
		supported = (&xray.Xray{}).Protocols()
	case "singbox":
		supported = (&singbox.SingBox{}).Protocols()
	default:
		return fmt.Errorf("unsupported standalone kernel %q", kernelType)
	}
	return validateStaticNode(spec, kernelType, supported, true)
}

func validateStaticNode(spec *model.NodeSpec, kernelType string, supported []string, standalone bool) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	if !containsString(supported, spec.Protocol) {
		return fmt.Errorf("protocol %q is not supported by kernel %q", spec.Protocol, kernelType)
	}
	if spec.TLS < 0 || spec.TLS > 2 {
		return fmt.Errorf("unsupported TLS mode")
	}
	if standalone && kernelType == "xray" && spec.Protocol == "hysteria" && spec.Version != 2 {
		return fmt.Errorf("xray requires hysteria protocol version 2")
	}
	if spec.TLS == 2 {
		if err := validateRealityRequirements(spec, kernelType); err != nil {
			return err
		}
		if err := validateShortIDs(spec.TLSSettings, kernelType, standalone, false); err != nil {
			return err
		}
		if kernelType == "singbox" {
			if err := validateSingBoxRealityPorts(spec.TLSSettings); err != nil {
				return err
			}
		}
		if standalone {
			return validateStandaloneReality(spec, kernelType)
		}
	}
	return nil
}

func validateStandaloneReality(spec *model.NodeSpec, kernelType string) error {
	if kernelType == "xray" {
		switch spec.Network {
		case "", "tcp", "raw", "grpc", "xhttp", "splithttp":
		default:
			return fmt.Errorf("unsupported xray REALITY transport")
		}
		if strings.TrimSpace(stringValue(spec.TLSSettings["server_name"])) == "" {
			return fmt.Errorf("xray REALITY requires tls_settings.server_name")
		}
	}
	key, err := base64.RawURLEncoding.DecodeString(stringValue(spec.TLSSettings["private_key"]))
	if err != nil || len(key) != 32 {
		return fmt.Errorf("invalid REALITY tls_settings.private_key")
	}
	if kernelType == "xray" {
		// Mirror Xray's literal suffix, including an already port-qualified
		// server_name. JoinHostPort would silently change the rendered target.
		dest, exists := spec.TLSSettings["dest"]
		if !exists {
			dest = stringValue(spec.TLSSettings["server_name"]) + ":443"
		}
		host, port, err := net.SplitHostPort(stringValue(dest))
		if err != nil || host == "" || strings.ContainsAny(host, " /?#@\\\t\n\r") || !validRealityPort(port) {
			return fmt.Errorf("invalid REALITY tls_settings.dest: expected host:port")
		}
	}
	return nil
}

func validateSingBoxRealityPorts(settings map[string]any) error {
	for name, raw := range settings {
		switch {
		case strings.EqualFold(name, "server_port"):
			if !validRealityPort(raw) {
				return fmt.Errorf("invalid REALITY tls_settings.server_port")
			}
		case strings.EqualFold(name, "dest"), strings.EqualFold(name, "server_name"):
			if target, ok := raw.(string); ok && strings.Contains(target, ":") && net.ParseIP(target) == nil {
				host, port, err := net.SplitHostPort(target)
				if err != nil || host == "" || !validRealityPort(port) {
					return fmt.Errorf("invalid REALITY tls_settings.server_port")
				}
			}
		}
	}
	return nil
}

func validRealityPort(value any) bool {
	port, err := strconv.ParseUint(fmt.Sprint(value), 10, 16)
	return err == nil && port > 0
}

// Check length before decoding: the sing-box renderer ultimately passes each
// value to a fixed eight-byte buffer. Managed panels also support an empty ID.
func validateShortIDs(settings map[string]any, kernelType string, standalone, shared bool) error {
	value, present := settings["short_id"]
	if kernelType == "singbox" {
		// mapstructure matches keys case-insensitively. Check every spelling,
		// even if a second spelling already passed validation.
		for name, v := range settings {
			if name != "short_id" && strings.EqualFold(name, "short_id") {
				if err := checkShortIDs(v, false, false, false); err != nil {
					return err
				}
			}
		}
	}
	if !present && !standalone {
		return nil
	}
	return checkShortIDs(value, standalone, standalone && kernelType == "xray", shared)
}

func checkShortIDs(value any, required, nonempty, shared bool) error {
	var ids []string
	switch v := value.(type) {
	case string:
		ids = []string{v}
	case []string:
		ids = v
	case []any:
		for i, item := range v {
			id, ok := item.(string)
			if !ok {
				return fmt.Errorf("invalid REALITY tls_settings.short_id[%d]", i)
			}
			ids = append(ids, id)
		}
	default:
		return fmt.Errorf("invalid REALITY tls_settings.short_id[0]")
	}
	if required && len(ids) == 0 {
		return fmt.Errorf("REALITY requires tls_settings.short_id")
	}
	var seen map[[8]byte]int
	if shared {
		seen = make(map[[8]byte]int, len(ids))
	}
	for i, id := range ids {
		if len(id) > 16 || len(id)%2 != 0 || nonempty && id == "" {
			return fmt.Errorf("invalid REALITY tls_settings.short_id[%d]", i)
		}
		var padded [8]byte
		if _, err := hex.Decode(padded[:], []byte(id)); err != nil {
			return fmt.Errorf("invalid REALITY tls_settings.short_id[%d]", i)
		}
		if shared {
			if prev, ok := seen[padded]; ok {
				return fmt.Errorf("tls_settings.short_id[%d] duplicates short_id[%d] after padding", i, prev)
			}
			seen[padded] = i
		}
	}
	return nil
}

// ValidateStandaloneCandidate checks the effective configuration without
// creating an inbound, contacting a network service, or persisting files.
func ValidateStandaloneCandidate(spec *model.NodeSpec, kcfg config.KernelConfig, users []model.UserSpec) error {
	if err := ValidateStandaloneRuntime(spec, kcfg.Type); err != nil {
		return err
	}
	if kcfg.Type == "xray" && kcfg.SharedReality != nil && kcfg.SharedReality.Enabled &&
		spec.Protocol == "vless" && spec.TLS == 2 && (spec.Network == "" || spec.Network == "tcp" || spec.Network == "raw") {
		if spec.GetProxyProtocol() {
			return fmt.Errorf("shared REALITY does not support PROXY protocol")
		}
		if err := validateShortIDs(spec.TLSSettings, kcfg.Type, true, true); err != nil {
			return err
		}
	}
	return validateStandaloneUsers(spec, kcfg.Type, users)
}

// The Xray validator ignores VLESS routing bytes. Use the same parser and
// identity projection for both cold-start checks and limiter ownership.
func xrayCredentialKey(spec *model.NodeSpec, user model.UserSpec) (string, bool) {
	if user.UUID == "" || user.ID <= 0 {
		return "", false
	}
	switch spec.Protocol {
	case "vless", "vmess":
		id, err := uuid.ParseString(user.UUID)
		if err != nil {
			return "", false
		}
		if spec.Protocol == "vless" {
			id = vless.ProcessUUID(id)
		}
		return string(id[:]), true
	case "hysteria":
		if id, err := googleUUID.Parse(user.UUID); err == nil {
			id[6], id[7] = 0, 0
			return "id:" + string(id[:]), true
		}
		return "auth:" + user.UUID, true
	case "shadowsocks":
		// The 2022 inbound derives the user key from fixed-width UUID text.
		var key [32]byte
		copy(key[:], user.UUID)
		switch strings.ToLower(strings.TrimSpace(spec.Cipher)) {
		case "2022-blake3-aes-128-gcm":
			return string(key[:16]), true
		case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
			return string(key[:]), true
		case "none", "plain":
			return "", false
		}
	}
	return user.UUID, true
}

func limitCredentialKey(spec *model.NodeSpec, user model.UserSpec) string {
	if spec != nil {
		if key, ok := xrayCredentialKey(spec, user); ok {
			return key
		}
	}
	return user.UUID
}

func validateStandaloneUsers(spec *model.NodeSpec, kernelType string, users []model.UserSpec) error {
	owners := make(map[string]int, len(users))
	allowPartial := kernelType == "xray" && spec.Protocol == "vless"
	for i, u := range users {
		key, ok := u.UUID, u.ID > 0 && u.UUID != ""
		if kernelType == "xray" {
			key, ok = xrayCredentialKey(spec, u)
			if !ok && spec.Protocol == "shadowsocks" && u.ID > 0 && u.UUID != "" {
				return fmt.Errorf("unsupported standalone.node.cipher")
			}
		} else if spec.Protocol == "tuic" {
			id, err := tuicUUID.FromString(u.UUID)
			key, ok = string(id[:]), ok && err == nil
		}
		prev, duplicate := owners[key]
		if !ok || duplicate {
			if allowPartial {
				continue
			}
			if duplicate {
				return fmt.Errorf("standalone.users[%d].uuid conflicts with users[%d]", i, prev)
			}
			return fmt.Errorf("invalid standalone.users[%d].uuid", i)
		}
		owners[key] = i
	}
	if len(owners) == 0 {
		return fmt.Errorf("standalone.users: no valid credentials")
	}
	return nil
}
