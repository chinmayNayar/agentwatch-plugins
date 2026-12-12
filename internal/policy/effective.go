package policy

import (
	"github.com/chinmayNayar/agentwatch-plugins/internal/client"
	"github.com/chinmayNayar/agentwatch-plugins/internal/config"
)

// EffectiveMode is the mode the sensor applies for one agent (WS1.3).
type EffectiveMode struct {
	Mode              string
	FailMode          string
	ModeSource        string
	FailSource        string
	Locked            bool
	OverrideAttempted bool // a setting made locally tried to loosen a locked mode
}

const (
	srcServer       = "server passport"
	srcServerLocked = "server passport (locked)"
)

var modeRank = map[string]int{config.ModeDryRun: 0, config.ModeEnforce: 1}
var failRank = map[string]int{config.FailOpen: 0, config.FailClosed: 1}

// Effective merges the local setting with the server's passport.
//
//   - A passport without mode_lock comes from a server that predates
//     server-controlled mode: local only, exactly as before.
//   - Locked: the stricter of the two. A looser local setting is ignored and,
//     when the developer set it (not a default), reported.
//   - Unlocked: a value the developer set locally wins; otherwise the
//     server's value applies.
//   - An unknown server value is no opinion.
func Effective(cfg *config.Config, pol *client.Policy) EffectiveMode {
	out := EffectiveMode{Mode: cfg.Mode, FailMode: cfg.FailMode,
		ModeSource: cfg.Sources["mode"], FailSource: cfg.Sources["fail_mode"]}
	if pol == nil || pol.ModeLock == nil {
		return out
	}
	out.Locked = *pol.ModeLock
	var a1, a2 bool
	out.Mode, out.ModeSource, a1 = merge(cfg.Mode, cfg.Sources["mode"], pol.PolicyMode, modeRank, out.Locked)
	out.FailMode, out.FailSource, a2 = merge(cfg.FailMode, cfg.Sources["fail_mode"], pol.EnforceMode, failRank, out.Locked)
	out.OverrideAttempted = a1 || a2
	return out
}

func merge(local, localSrc, server string, rank map[string]int, locked bool) (val, src string, attempted bool) {
	sr, ok := rank[server]
	if !ok {
		return local, localSrc, false
	}
	explicit := localSrc != "" && localSrc != "default"
	if !locked {
		if explicit {
			return local, localSrc, false
		}
		return server, srcServer, false
	}
	if sr > rank[local] {
		return server, srcServerLocked, explicit
	}
	return local, localSrc, false
}

// WithEffective returns a copy of cfg whose Mode and FailMode are the
// effective ones, for the decision code that reads cfg.
func WithEffective(cfg *config.Config, pol *client.Policy) *config.Config {
	eff := Effective(cfg, pol)
	c := *cfg
	c.Mode, c.FailMode = eff.Mode, eff.FailMode
	c.Sources = map[string]string{}
	for k, v := range cfg.Sources {
		c.Sources[k] = v
	}
	c.Sources["mode"], c.Sources["fail_mode"] = eff.ModeSource, eff.FailSource
	return &c
}
