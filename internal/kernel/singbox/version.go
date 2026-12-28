package singbox

import (
	"runtime/debug"

	"github.com/sagernet/sing-box/constant"
)

func (s *SingBox) CoreVersion() string {
	if version := constant.Version; version != "" && version != "unknown" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		return singBoxModuleVersion(info.Deps)
	}
	return "unknown"
}

func singBoxModuleVersion(deps []*debug.Module) string {
	for _, dep := range deps {
		if dep.Path != "github.com/sagernet/sing-box" {
			continue
		}
		if replacement := dep.Replace; replacement != nil && replacement.Version != "" && replacement.Version != "unknown" {
			return replacement.Version
		}
		if dep.Version != "" {
			return dep.Version
		}
	}
	return "unknown"
}
