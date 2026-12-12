package policy

import (
	"fmt"
	"testing"

	"github.com/chinmayNayar/agentwatch-plugins/internal/client"
	"github.com/chinmayNayar/agentwatch-plugins/internal/config"
	"github.com/chinmayNayar/agentwatch-plugins/internal/event"
)

// WS1.3: the mode the sensor applies, from the local setting and the
// server's passport. Rules:
//   - an old server (no mode_lock field) has no say: today's behaviour;
//   - locked: the stricter of server and local; a looser local setting is
//     ignored and reported;
//   - unlocked: a setting the developer made locally wins; otherwise the
//     server's value applies;
//   - an unknown server value is no opinion.
func cfgWith(mode, modeSrc, fail, failSrc string) *config.Config {
	return &config.Config{Mode: mode, FailMode: fail,
		Sources: map[string]string{"mode": modeSrc, "fail_mode": failSrc}}
}

func passport(mode, fail string, lock *bool) *client.Policy {
	return &client.Policy{AgentName: "claude-code@dev", PolicyMode: mode, EnforceMode: fail, ModeLock: lock}
}

func ptr(b bool) *bool { return &b }

func TestEffectiveModeMatrix(t *testing.T) {
	const (
		D  = config.ModeDryRun
		E  = config.ModeEnforce
		FO = config.FailOpen
		FC = config.FailClosed
	)
	type want struct {
		mode, fail string
		attempted  bool
	}
	cases := []struct {
		name    string
		cfg     *config.Config
		pol     *client.Policy
		want    want
		wantSrc string
	}{
		// No passport, or an old server: local only.
		{"no passport", cfgWith(D, "default", FO, "default"), nil, want{D, FO, false}, "default"},
		{"old server ignored", cfgWith(D, "default", FO, "default"), passport(E, FC, nil), want{D, FO, false}, "default"},
		// Unlocked.
		{"unlocked, local default, server enforce", cfgWith(D, "default", FO, "default"), passport(E, FO, ptr(false)), want{E, FO, false}, "server passport"},
		{"unlocked, local set dry_run wins", cfgWith(D, "config file", FO, "default"), passport(E, FO, ptr(false)), want{D, FO, false}, "config file"},
		{"unlocked, local set enforce wins", cfgWith(E, "AGENTWATCH_MODE", FO, "default"), passport(D, FO, ptr(false)), want{E, FO, false}, "AGENTWATCH_MODE"},
		{"unlocked, server fail_closed, local default", cfgWith(D, "default", FO, "default"), passport(D, FC, ptr(false)), want{D, FC, false}, "server passport"},
		{"unlocked, unknown server mode", cfgWith(D, "default", FO, "default"), passport("block_all", "maybe", ptr(false)), want{D, FO, false}, "default"},
		// Locked.
		{"locked, server enforce beats local dry_run", cfgWith(D, "config file", FO, "default"), passport(E, FO, ptr(true)), want{E, FO, true}, "server passport (locked)"},
		{"locked, local default not an attempt", cfgWith(D, "default", FO, "default"), passport(E, FO, ptr(true)), want{E, FO, false}, "server passport (locked)"},
		{"locked, local enforce tightens", cfgWith(E, "config file", FO, "default"), passport(D, FO, ptr(true)), want{E, FO, false}, "config file"},
		{"locked, same mode", cfgWith(E, "config file", FO, "default"), passport(E, FO, ptr(true)), want{E, FO, false}, "config file"},
		{"locked, fail_closed beats local fail_open", cfgWith(E, "default", FO, "config file"), passport(E, FC, ptr(true)), want{E, FC, true}, "default"},
		{"locked, local fail_closed tightens", cfgWith(E, "default", FC, "config file"), passport(E, FO, ptr(true)), want{E, FC, false}, "default"},
		{"locked, unknown server values", cfgWith(D, "config file", FO, "default"), passport("?", "?", ptr(true)), want{D, FO, false}, "config file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Effective(c.cfg, c.pol)
			if got.Mode != c.want.mode || got.FailMode != c.want.fail || got.OverrideAttempted != c.want.attempted {
				t.Fatalf("got mode=%s fail=%s attempted=%v, want %+v", got.Mode, got.FailMode, got.OverrideAttempted, c.want)
			}
			if got.ModeSource != c.wantSrc {
				t.Fatalf("mode source %q, want %q", got.ModeSource, c.wantSrc)
			}
		})
	}
}

func TestEffectiveDoesNotMutateConfig(t *testing.T) {
	cfg := cfgWith(config.ModeDryRun, "config file", config.FailOpen, "default")
	_ = Effective(cfg, passport(config.ModeEnforce, config.FailClosed, ptr(true)))
	if cfg.Mode != config.ModeDryRun || cfg.FailMode != config.FailOpen {
		t.Fatal("Effective must not change the caller's config")
	}
}

func TestApplyEffectiveConfigFeedsApplyMode(t *testing.T) {
	// A locked enforce passport turns a would-block into a block even though
	// the local config says dry_run.
	cfg := cfgWith(config.ModeDryRun, "config file", config.FailOpen, "default")
	eff := WithEffective(cfg, passport(config.ModeEnforce, config.FailOpen, ptr(true)))
	if eff.Mode != config.ModeEnforce {
		t.Fatal(fmt.Sprint("effective config mode ", eff.Mode))
	}
}

// In dry_run, a tool outside allowed_tools is
// recorded as "would have denied" and runs; a tool on denied_tools is
// blocked in every mode.
func TestDryRunSoftensAllowedToolsButNotDeniedTools(t *testing.T) {
	cfg := cfgWith(config.ModeDryRun, "default", config.FailOpen, "default")
	pol := &client.Policy{AgentName: "claude-code@dev", AllowedTools: []string{"Read"}, DeniedTools: []string{"WebFetch"}}

	notAllowed := &event.Event{Kind: event.PreTool, CanBlock: true, ToolName: "Bash", Class: event.ClassShell}
	v, _ := Local(notAllowed, cfg, pol, t.TempDir())
	out, _ := ApplyMode(cfg, v)
	if out.Decision != event.Allow || out.WouldHave != event.Deny {
		t.Fatalf("allowed_tools in dry_run: got %+v, want allow with would_have=deny", out)
	}

	denied := &event.Event{Kind: event.PreTool, CanBlock: true, ToolName: "WebFetch", Class: event.ClassNetwork}
	v, _ = Local(denied, cfg, pol, t.TempDir())
	out, _ = ApplyMode(cfg, v)
	if out.Decision != event.Deny {
		t.Fatalf("denied_tools must block in dry_run: got %+v", out)
	}
}
