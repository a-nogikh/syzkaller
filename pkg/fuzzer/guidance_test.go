// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package fuzzer

import (
	"math/rand"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/corpus"
	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/pkg/signal"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGuidanceDecayAndBumpOnPolicyChange(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)
	ctx := t.Context()

	curTime := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	f := NewFuzzer(ctx, &Config{
		Corpus: corpus.NewCorpus(ctx),
		EnabledCalls: map[*prog.Syscall]bool{
			target.SyscallMap["test$res0"]: true,
			target.SyscallMap["test$int"]:  true,
		},
		PatchTest: true,
	}, rand.New(rand.NewSource(1)), target)
	f.timeNow = func() time.Time { return curTime }

	assert.Equal(t, 0.0, f.GuidedShare())

	tmplA := &prog.CallTemplate{
		ID:     "tmpl-a",
		Intent: "test res0",
		Steps: []prog.TemplateStep{
			{Syscall: target.SyscallMap["test$res0"], UseResourceFromStep: -1, UseVmaFromStep: -1},
		},
	}
	g1 := &prog.PatchGuidance{Templates: []*prog.CallTemplate{tmplA}}
	require.True(t, f.SetGuidance(g1))
	assert.InDelta(t, 0.25, f.GuidedShare(), 1e-6)

	// After 30 minutes, share must decay smoothly toward the 5% floor.
	curTime = curTime.Add(30 * time.Minute)
	decayed30 := f.GuidedShare()
	assert.Less(t, decayed30, 0.12)
	assert.Greater(t, decayed30, 0.05)

	// Re-submitting an identical policy at a check-in must NOT bump attention back to 25%.
	g1Same := &prog.PatchGuidance{
		Templates: []*prog.CallTemplate{
			{
				ID:     "tmpl-a",
				Intent: "test res0",
				Steps: []prog.TemplateStep{
					{Syscall: target.SyscallMap["test$res0"], UseResourceFromStep: -1, UseVmaFromStep: -1},
				},
			},
		},
	}
	assert.False(t, f.SetGuidance(g1Same))
	assert.InDelta(t, decayed30, f.GuidedShare(), 1e-6)

	// Submitting a modified policy at a check-in MUST bump attention back to 25%.
	g2 := &prog.PatchGuidance{
		Templates: []*prog.CallTemplate{
			{
				ID:     "tmpl-b",
				Intent: "test int",
				Steps: []prog.TemplateStep{
					{Syscall: target.SyscallMap["test$int"], UseResourceFromStep: -1, UseVmaFromStep: -1},
				},
			},
		},
	}
	require.True(t, f.SetGuidance(g2))
	assert.InDelta(t, 0.25, f.GuidedShare(), 1e-6)

	// Stalled templates (>=1500 execs, 0 hits) halve the variable attention span.
	g2.Templates[0].Execs.Store(2000)
	assert.InDelta(t, 0.15, f.GuidedShare(), 1e-6)
}

func TestGuidanceExecutionMixAndSignalAttribution(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)
	ctx := t.Context()

	f := NewFuzzer(ctx, &Config{
		Corpus:   corpus.NewCorpus(ctx),
		Coverage: true,
		EnabledCalls: map[*prog.Syscall]bool{
			target.SyscallMap["test$res0"]: true,
			target.SyscallMap["test$int"]:  true,
		},
		PatchTest: true,
	}, rand.New(rand.NewSource(7)), target)

	tmpl := &prog.CallTemplate{
		ID:     "tmpl-hit",
		Intent: "trigger new signal",
		Steps: []prog.TemplateStep{
			{Syscall: target.SyscallMap["test$int"], UseResourceFromStep: -1, UseVmaFromStep: -1},
		},
	}
	require.True(t, f.SetGuidance(&prog.PatchGuidance{Templates: []*prog.CallTemplate{tmpl}}))

	const total = 400
	guidedReqs := 0
	for range total {
		req := f.Next()
		if req.Stat == f.statExecGuided {
			guidedReqs++
		}
		req.Done(&queue.Result{Status: queue.Success})
	}
	assert.InDelta(t, total*0.25, guidedReqs, total*0.07)
	assert.GreaterOrEqual(t, int(tmpl.Execs.Load()), guidedReqs)

	// Simulate a guided request discovering stable new signal and verify NewSignalHits attribution.
	var req *queue.Request
	for range 200 {
		cand := f.genFuzz()
		if cand.Stat == f.statExecGuided {
			req = cand
			break
		}
		cand.Done(&queue.Result{Status: queue.Success})
	}
	require.NotNil(t, req, "expected genFuzz to produce a guided request")
	callInfo := []*flatrpc.CallInfo{{Signal: []uint64{0xabc001}}}
	req.Done(&queue.Result{
		Status: queue.Success,
		Info:   &flatrpc.ProgInfo{Calls: callInfo},
	})

	// Drive triage/deflake requests until the corpus receives the new input.
	deadline := time.Now().Add(5 * time.Second)
	for len(f.Config.Corpus.Programs()) == 0 && time.Now().Before(deadline) {
		nextReq := f.Next()
		nextCalls := make([]*flatrpc.CallInfo, len(nextReq.Prog.Calls))
		if len(nextCalls) > 0 {
			nextCalls[0] = &flatrpc.CallInfo{Signal: []uint64{0xabc001}, Cover: []uint64{0xabc001}}
		}
		nextReq.Done(&queue.Result{
			Status: queue.Success,
			Info:   &flatrpc.ProgInfo{Calls: nextCalls},
		})
	}
	require.NotEmpty(t, f.Config.Corpus.Programs())
	stats, share := f.GuidanceStats()
	require.Len(t, stats, 1)
	assert.Equal(t, uint64(1), stats[0].NewSignalHits)
	assert.Greater(t, share, 0.20)
}

func TestGuidanceEmptyTemplateAndCollideExecs(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)
	ctx := t.Context()

	callRes0 := target.SyscallMap["test$res0"]
	callInt := target.SyscallMap["test$int"]
	f := NewFuzzer(ctx, &Config{
		Corpus:   corpus.NewCorpus(ctx),
		Coverage: true,
		Collide:  true,
		EnabledCalls: map[*prog.Syscall]bool{
			callRes0: true,
			callInt:  true,
		},
		PatchTest: true,
	}, rand.New(rand.NewSource(19)), target)

	// Empty-steps templates must yield 0 guided share.
	require.True(t, f.SetGuidance(&prog.PatchGuidance{
		Templates: []*prog.CallTemplate{{ID: "empty"}},
	}))
	assert.Equal(t, 0.0, f.GuidedShare())

	tmpl := &prog.CallTemplate{
		ID:     "tmpl-collide",
		Intent: "track non-collided execs",
		Steps: []prog.TemplateStep{
			{Syscall: callRes0, UseResourceFromStep: -1, UseVmaFromStep: -1},
		},
	}
	require.True(t, f.SetGuidance(&prog.PatchGuidance{
		Templates: []*prog.CallTemplate{tmpl},
	}))

	// Under Collide=true, signal-less collided requests must NOT increment tmpl.Execs.
	guidedNonCollide := uint64(0)
	sawCollide := false
	for range 200 {
		req := f.genFuzz()
		if req.Stat == f.statExecGuided {
			guidedNonCollide++
		}
		if req.Stat == f.statExecCollide {
			sawCollide = true
		}
		req.Done(&queue.Result{Status: queue.Success})
	}
	assert.True(t, sawCollide)
	assert.Equal(t, guidedNonCollide, tmpl.Execs.Load())
}

func TestGuidanceHitRefreshesDecay(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)
	ctx := t.Context()

	curTime := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	f := NewFuzzer(ctx, &Config{
		Corpus:   corpus.NewCorpus(ctx),
		Coverage: true,
		EnabledCalls: map[*prog.Syscall]bool{
			target.SyscallMap["test$res0"]: true,
		},
		PatchTest: true,
	}, rand.New(rand.NewSource(7)), target)
	f.timeNow = func() time.Time { return curTime }

	tmpl := &prog.CallTemplate{
		ID:    "active-tmpl",
		Steps: []prog.TemplateStep{{Syscall: target.SyscallMap["test$res0"], UseResourceFromStep: -1, UseVmaFromStep: -1}},
	}
	require.True(t, f.SetGuidance(&prog.PatchGuidance{Templates: []*prog.CallTemplate{tmpl}}))

	// Decay for 20 minutes, then record a guided hit -> share should increase, never above initial.
	curTime = curTime.Add(20 * time.Minute)
	decayed := f.GuidedShare()
	assert.Less(t, decayed, 0.15)

	f.noteGuidedHit(tmpl)
	refreshed := f.GuidedShare()
	assert.Greater(t, refreshed, decayed)
	assert.LessOrEqual(t, refreshed, guidanceInitialShare)

	// Stale template from an old policy must not refresh share.
	stale := &prog.CallTemplate{ID: "stale"}
	f.noteGuidedHit(stale)
	assert.Equal(t, refreshed, f.GuidedShare())
}

func TestCallBelongsToTemplate(t *testing.T) {
	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)

	p, err := target.Deserialize([]byte(`r0 = openat(0xffffffffffffff9c, &AUTO='./file0\x00', 0x42, 0x1ff)
write(r0, &AUTO="01020304", 0x4)
getpid()
`), prog.Strict)
	require.NoError(t, err)

	tmpl := &prog.CallTemplate{
		ID: "open-only",
		Steps: []prog.TemplateStep{
			{Syscall: target.SyscallMap["openat"], UseResourceFromStep: -1, UseVmaFromStep: -1},
		},
	}
	assert.True(t, callBelongsToTemplate(p, 0, tmpl), "direct template step must be credited")
	assert.True(t, callBelongsToTemplate(p, 1, tmpl), "call consuming template-produced resource must be credited")
	assert.False(t, callBelongsToTemplate(p, 2, tmpl), "unrelated call must not be credited")
	assert.False(t, callBelongsToTemplate(p, -1, tmpl), ".extra (-1) must not be credited")
}

func TestMutateGuidedProgRequestWithPopulatedCorpus(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)
	ctx := t.Context()

	callRes0 := target.SyscallMap["test$res0"]
	callInt := target.SyscallMap["test$int"]
	c := corpus.NewCorpus(ctx)
	seedP := target.Generate(rand.NewSource(1), 3, target.BuildChoiceTable(nil, map[*prog.Syscall]bool{
		callRes0: true,
		callInt:  true,
	}))
	c.Save(corpus.NewInput{Prog: seedP, Signal: signal.FromRaw([]uint64{1, 2}, 0)})
	require.NotEmpty(t, c.Programs())

	f := NewFuzzer(ctx, &Config{
		Corpus:   c,
		Coverage: true,
		EnabledCalls: map[*prog.Syscall]bool{
			callRes0: true,
			callInt:  true,
		},
		PatchTest: true,
	}, rand.New(rand.NewSource(11)), target)

	tmpl := &prog.CallTemplate{
		ID: "mutate-tmpl",
		Steps: []prog.TemplateStep{
			{Syscall: callInt, UseResourceFromStep: -1, UseVmaFromStep: -1},
		},
	}
	g := &prog.PatchGuidance{Templates: []*prog.CallTemplate{tmpl}}
	require.True(t, f.SetGuidance(g))

	// With populated corpus, mutateGuidedProgRequest should only return statExecGuided when
	// the template was actually applied, and nil otherwise so genFuzz falls back to GenerateGuided.
	gotGuided := 0
	for range 40 {
		req, used := mutateGuidedProgRequest(f, f.rand(), g)
		if req == nil {
			assert.Nil(t, used)
			continue
		}
		assert.Equal(t, f.statExecGuided, req.Stat)
		assert.Equal(t, tmpl, used)
		assert.True(t, progHasAnyTemplateStep(req.Prog, tmpl))
		gotGuided++
	}
	assert.Greater(t, gotGuided, 0, "expected mutateGuidedProgRequest to apply template on populated corpus")
}
