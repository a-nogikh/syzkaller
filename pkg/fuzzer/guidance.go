// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package fuzzer

import (
	"math"
	"math/rand"
	"slices"
	"time"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/prog"
)

const (
	// Guided attention starts at 25% of genFuzz when a new policy is installed and
	// decays smoothly toward a 5% floor until a subsequent check-in changes the policy.
	guidanceInitialShare = 0.25
	guidanceFloorShare   = 0.05
	guidanceDecayTau     = 18 * time.Minute
	guidanceHitRefresh   = 2 * time.Minute
	guidanceStallExecs   = 1500
)

type TemplateStat struct {
	ID            string   `json:"id"`
	Intent        string   `json:"intent"`
	Steps         []string `json:"steps"`
	Execs         uint64   `json:"execs"`
	NewSignalHits uint64   `json:"new_signal_hits"`
}

func (fuzzer *Fuzzer) now() time.Time {
	if fuzzer.timeNow != nil {
		return fuzzer.timeNow()
	}
	return time.Now()
}

// SetGuidance installs or updates the active PatchGuidance policy.
// It returns true and resets the attention decay timer back to 25% only if the
// canonical policy fingerprint changed; identical policies preserve existing
// telemetry counters and let attention continue decaying smoothly.
func (fuzzer *Fuzzer) SetGuidance(g *prog.PatchGuidance) bool {
	fuzzer.guidanceMu.Lock()
	if g == nil {
		had := fuzzer.guidance != nil
		fuzzer.guidance = nil
		fuzzer.guidanceActive.Store(false)
		fuzzer.guidanceFingerprint = ""
		fuzzer.guidanceSetAt = time.Time{}
		fuzzer.guidanceMu.Unlock()
		return had
	}
	fp := g.Fingerprint()
	if fp != "" && fp == fuzzer.guidanceFingerprint {
		fuzzer.guidanceMu.Unlock()
		return false
	}
	fuzzer.guidance = g
	fuzzer.guidanceActive.Store(hasNonEmptyTemplate(g))
	fuzzer.guidanceFingerprint = fp
	fuzzer.guidanceSetAt = fuzzer.now()
	fuzzer.guidanceMu.Unlock()
	return true
}

func (fuzzer *Fuzzer) Guidance() *prog.PatchGuidance {
	fuzzer.guidanceMu.RLock()
	defer fuzzer.guidanceMu.RUnlock()
	return fuzzer.guidance
}

func (fuzzer *Fuzzer) GuidedShare() float64 {
	_, share := fuzzer.activeGuidanceAndShare()
	return share
}

// noteGuidedHit gently refreshes the guidance decay timer when a template from the
// currently active policy discovers new stable corpus signal, keeping productive
// guidance active while still decaying to the floor once hits stop.
func (fuzzer *Fuzzer) noteGuidedHit(tmpl *prog.CallTemplate) {
	if tmpl == nil || !fuzzer.guidanceActive.Load() {
		return
	}
	fuzzer.guidanceMu.Lock()
	defer fuzzer.guidanceMu.Unlock()
	if fuzzer.guidance == nil || !slices.Contains(fuzzer.guidance.Templates, tmpl) {
		return
	}
	now := fuzzer.now()
	if bumped := fuzzer.guidanceSetAt.Add(guidanceHitRefresh); bumped.Before(now) {
		fuzzer.guidanceSetAt = bumped
	} else {
		fuzzer.guidanceSetAt = now
	}
}

func hasNonEmptyTemplate(g *prog.PatchGuidance) bool {
	return g != nil && slices.ContainsFunc(g.Templates, func(t *prog.CallTemplate) bool {
		return t != nil && slices.ContainsFunc(t.Steps, func(st prog.TemplateStep) bool {
			return st.Syscall != nil
		})
	})
}

func (fuzzer *Fuzzer) activeGuidanceAndShare() (*prog.PatchGuidance, float64) {
	if !fuzzer.guidanceActive.Load() {
		return nil, 0
	}
	fuzzer.guidanceMu.RLock()
	g := fuzzer.guidance
	setAt := fuzzer.guidanceSetAt
	fuzzer.guidanceMu.RUnlock()

	if !hasNonEmptyTemplate(g) {
		return g, 0
	}
	elapsed := max(time.Duration(0), fuzzer.now().Sub(setAt))
	span := guidanceInitialShare - guidanceFloorShare
	if g.AllTemplatesStalled(guidanceStallExecs) {
		span *= 0.5
	}
	share := guidanceFloorShare + span*math.Exp(-elapsed.Seconds()/guidanceDecayTau.Seconds())
	return g, share
}

func (fuzzer *Fuzzer) GuidanceStats() ([]TemplateStat, float64) {
	g, share := fuzzer.activeGuidanceAndShare()
	if g == nil {
		return nil, 0
	}
	out := make([]TemplateStat, 0, len(g.Templates))
	for _, t := range g.Templates {
		if t == nil {
			continue
		}
		steps := make([]string, 0, len(t.Steps))
		for _, st := range t.Steps {
			if st.Syscall != nil {
				steps = append(steps, st.Syscall.Name)
			}
		}
		out = append(out, TemplateStat{
			ID:            t.ID,
			Intent:        t.Intent,
			Steps:         steps,
			Execs:         t.Execs.Load(),
			NewSignalHits: t.NewSignalHits.Load(),
		})
	}
	return out, share
}

func genGuidedProgRequest(fuzzer *Fuzzer, rnd *rand.Rand, g *prog.PatchGuidance) (*queue.Request, *prog.CallTemplate) {
	p, tmpl := fuzzer.target.GenerateGuided(
		rnd,
		fuzzer.RecommendedCalls(),
		fuzzer.ChoiceTable(),
		fuzzer.spliceCorpus(rnd),
		g,
	)
	stat := fuzzer.statExecGenerate
	if tmpl != nil {
		stat = fuzzer.statExecGuided
	}
	return &queue.Request{
		Prog:     p,
		ExecOpts: setFlags(flatrpc.ExecFlagCollectSignal),
		Stat:     stat,
	}, tmpl
}

func mutateGuidedProgRequest(fuzzer *Fuzzer, rnd *rand.Rand,
	g *prog.PatchGuidance) (*queue.Request, *prog.CallTemplate) {
	p := fuzzer.Config.Corpus.ChooseProgram(rnd)
	if p == nil {
		return nil, nil
	}
	newP := p.Clone()
	var used *prog.CallTemplate
	opts := prog.DefaultMutateOpts
	opts.ExpectedIterations = 3
	opts.ApplyTemplateWeight = 600
	opts.Guidance = g
	opts.UsedTemplate = &used
	newP.MutateWithOpts(
		rnd,
		fuzzer.RecommendedCalls(),
		fuzzer.ChoiceTable(),
		fuzzer.Config.NoMutateCalls,
		fuzzer.spliceCorpus(rnd),
		opts,
	)
	if used == nil || !progHasAnyTemplateStep(newP, used) {
		return nil, nil
	}
	return &queue.Request{
		Prog:     newP,
		ExecOpts: setFlags(flatrpc.ExecFlagCollectSignal),
		Stat:     fuzzer.statExecGuided,
	}, used
}

func progHasAnyTemplateStep(p *prog.Prog, tmpl *prog.CallTemplate) bool {
	if p == nil || tmpl == nil {
		return false
	}
	return slices.ContainsFunc(p.Calls, func(c *prog.Call) bool {
		return callMatchesTemplateStep(c, tmpl)
	})
}

func callMatchesTemplateStep(c *prog.Call, tmpl *prog.CallTemplate) bool {
	if c == nil || tmpl == nil {
		return false
	}
	return slices.ContainsFunc(tmpl.Steps, func(st prog.TemplateStep) bool {
		return c.Meta == st.Syscall
	})
}

// callBelongsToTemplate reports whether the winning call in a minimized program
// is itself a template step or consumes a resource produced by a template step.
func callBelongsToTemplate(p *prog.Prog, callIdx int, tmpl *prog.CallTemplate) bool {
	if p == nil || tmpl == nil || callIdx < 0 || callIdx >= len(p.Calls) {
		return false
	}
	win := p.Calls[callIdx]
	if callMatchesTemplateStep(win, tmpl) {
		return true
	}
	templateRes := make(map[*prog.ResultArg]bool)
	for _, c := range p.Calls[:callIdx] {
		if !callMatchesTemplateStep(c, tmpl) {
			continue
		}
		prog.ForeachArg(c, func(arg prog.Arg, _ *prog.ArgCtx) {
			if res, ok := arg.(*prog.ResultArg); ok && res.Dir() != prog.DirIn {
				templateRes[res] = true
			}
		})
	}
	if len(templateRes) == 0 {
		return false
	}
	consumes := false
	prog.ForeachArg(win, func(arg prog.Arg, _ *prog.ArgCtx) {
		if res, ok := arg.(*prog.ResultArg); ok && res.Res != nil && templateRes[res.Res] {
			consumes = true
		}
	})
	return consumes
}
