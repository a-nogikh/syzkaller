// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package diff

import (
	"context"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/aflow/backend"
	"github.com/google/syzkaller/pkg/aflow/trajectory"
	"github.com/google/syzkaller/pkg/corpus"
	coverbackend "github.com/google/syzkaller/pkg/cover/backend"
	"github.com/google/syzkaller/pkg/fuzzer"
	"github.com/google/syzkaller/pkg/manager"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/pkg/repro"
	"github.com/google/syzkaller/pkg/vminfo"
	"github.com/google/syzkaller/prog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockGuidanceKernel struct {
	*MockKernel
	fuzzerObj *fuzzer.Fuzzer
	enabled   map[*prog.Syscall]bool
}

func (m *mockGuidanceKernel) FuzzerObj() *fuzzer.Fuzzer {
	return m.fuzzerObj
}

func (m *mockGuidanceKernel) ReportGenerator() *manager.ReportGeneratorWrapper {
	return nil
}

func (m *mockGuidanceKernel) EnabledSyscalls() map[*prog.Syscall]bool {
	return m.enabled
}

func TestPatchLineMapperRenderAndClosestCorpus(t *testing.T) {
	srcDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(srcDir, "mm"), 0755))
	srcCode := `int foo_collapse(unsigned long addr, int flags)
{
	if (!(flags & 0x2))
		return -EINVAL;
	if (addr & 0xfff)
		return -EINVAL;
	return do_collapse(addr);
}
`
	require.NoError(t, os.WriteFile(filepath.Join(srcDir, "mm/khugepaged.c"), []byte(srcCode), 0644))

	mapper := &patchLineMapper{
		windows: []sourceWindow{
			{File: "mm/khugepaged.c", FuncName: "foo_collapse", StartLine: 1, EndLine: 8},
		},
		linePCs: map[string]map[int][]uint64{
			"mm/khugepaged.c": {
				3: {0xffffffff81001000},
				4: {0xffffffff81001010},
				5: {0xffffffff81001020},
				7: {0xffffffff81001030},
			},
		},
		allPCs: map[uint64]int{
			0xffffffff81001000: 3,
			0xffffffff81001010: 4,
			0xffffffff81001020: 5,
			0xffffffff81001030: 7,
		},
	}

	covered := map[uint64]struct{}{
		0xffffffff81001000: {},
		0xffffffff81001010: {},
	}
	report := mapper.Render(srcDir, covered)
	assert.Contains(t, report, "2 / 4 covered (50.0%)")
	assert.Contains(t, report, "mm/khugepaged.c : foo_collapse (lines 1..8) — 2 / 4 covered (50.0%)")
	assert.Contains(t, report, "[+]    4 |")
	assert.Contains(t, report, "[!]    5 |")
	assert.Contains(t, report, "[!]    7 |")
	assert.Contains(t, report, "read-source")

	snap := mapper.NewCoverageSnapshot(covered)
	lineCov, err := snap.FileLineCoverage("mm/khugepaged.c")
	require.NoError(t, err)
	assert.True(t, lineCov[3])
	assert.True(t, lineCov[4])
	assert.False(t, lineCov[5])
	assert.False(t, lineCov[7])

	fnLoc := snap.FunctionLocation("foo_collapse")
	require.True(t, fnLoc.Found)
	assert.False(t, fnLoc.Uninstrumented)
	assert.Equal(t, "mm/khugepaged.c", fnLoc.File)
	assert.Equal(t, 1, fnLoc.StartLine)
	assert.Equal(t, 8, fnLoc.EndLine)

	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)
	corp := corpus.NewCorpus(t.Context())

	shortProg, err := target.Deserialize([]byte("madvise(&(0x7f0000000000/0x2000)=nil, 0x2000, 0x19)\n"), prog.Strict)
	require.NoError(t, err)
	corp.Save(corpus.NewInput{
		Prog:  shortProg,
		Call:  0,
		Cover: []uint64{0xffffffff81001000, 0xffffffff81001020},
	})

	closest := selectClosestCorpusPrograms(corp, mapper)
	assert.Contains(t, closest, "madvise")
	assert.Contains(t, closest, "2 modified-function PCs")
}

func TestGuidanceCheckInScheduleAndArtifacts(t *testing.T) {
	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)

	enabled := map[*prog.Syscall]bool{
		target.SyscallMap["mmap"]:     true,
		target.SyscallMap["mprotect"]: true,
		target.SyscallMap["madvise"]:  true,
		target.SyscallMap["munmap"]:   true,
	}
	fuzzerObj := fuzzer.NewFuzzer(t.Context(), &fuzzer.Config{
		Corpus:       corpus.NewCorpus(t.Context()),
		Coverage:     true,
		EnabledCalls: enabled,
		PatchTest:    true,
	}, rand.New(rand.NewSource(1)), target)

	artDir := filepath.Join(t.TempDir(), "llm")
	var roundsSeen atomic.Int32
	round3Done := make(chan struct{})

	gcfg := &GuidanceConfig{
		ArtifactsDir: artDir,
		Patches:      [][]byte{[]byte("diff --git a/mm/foo.c b/mm/foo.c\n")},
		InitialDelay: 15 * time.Millisecond,
		Interval:     25 * time.Millisecond,
		RunFlow: func(ctx context.Context, args ai.PatchGuidanceArgs, round int) (
			ai.PatchGuidanceResult, []*trajectory.Span, error) {
			roundsSeen.Store(int32(round))
			spans := []*trajectory.Span{
				{
					Type:         trajectory.SpanLLM,
					Name:         "gemini-4-hydrogen",
					Started:      time.Now(),
					Finished:     time.Now().Add(time.Millisecond),
					InputTokens:  1200,
					OutputTokens: 250,
				},
			}
			switch round {
			case 1:
				assert.Equal(t, "(initial check-in)", args.PreviousGuidance)
				return ai.PatchGuidanceResult{
					Reasoning: "Initial check-in policy.",
					Templates: []ai.PatchGuidanceTemplate{
						{
							ID:     "vma-step",
							Intent: "map RW VMA",
							Steps: []ai.PatchGuidanceStep{
								{Syscall: "mmap", UseResourceFromStep: -1, UseVmaFromStep: -1},
							},
						},
					},
				}, spans, nil
			case 2:
				assert.Contains(t, args.PreviousGuidance, "vma-step")
				return ai.PatchGuidanceResult{
					Reasoning:    "Keep active policy.",
					KeepExisting: true,
				}, spans, nil
			default:
				select {
				case <-round3Done:
				default:
					close(round3Done)
				}
				return ai.PatchGuidanceResult{
					Reasoning: "Pivot to madvise collapse.",
					Templates: []ai.PatchGuidanceTemplate{
						{
							ID:     "vma-collapse",
							Intent: "collapse VMA",
							Steps: []ai.PatchGuidanceStep{
								{Syscall: "mmap", UseResourceFromStep: -1, UseVmaFromStep: -1},
								{
									Syscall:             "madvise",
									UseResourceFromStep: -1,
									UseVmaFromStep:      0,
									Fields:              []ai.PatchGuidanceField{{Field: "advice", ConstExpr: "MADV_COLLAPSE"}},
								},
							},
						},
					},
				}, spans, nil
			}
		},
	}

	env := newTestEnv(t, &Config{Guidance: gcfg})
	env.new.ConfigVal = &mgrconfig.Config{Reproduce: false}
	env.new.ConfigVal.TargetArch = "amd64"
	env.new.ConfigVal.Target = target
	gk := &mockGuidanceKernel{
		MockKernel: env.new,
		fuzzerObj:  fuzzerObj,
		enabled:    enabled,
	}
	env.diffCtx.new = gk
	env.new.FinishCorpusTriage()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- env.diffCtx.guidanceLoop(ctx)
	}()

	select {
	case <-round3Done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for 3 guidance check-in rounds")
	}
	// Let round 3 finish writing its artifacts before cancelling.
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(artDir, "checkin_3_guidance.json"))
		return err == nil
	}, 2*time.Second, 10*time.Millisecond)

	cancel()
	require.NoError(t, <-done)
	env.diffCtx.saveGuidanceSummary()

	assert.GreaterOrEqual(t, roundsSeen.Load(), int32(3))
	assert.FileExists(t, filepath.Join(artDir, "checkin_1_prompt.txt"))
	assert.FileExists(t, filepath.Join(artDir, "checkin_1_guidance.json"))
	assert.FileExists(t, filepath.Join(artDir, "checkin_1_samples.syz"))
	assert.FileExists(t, filepath.Join(artDir, "checkin_2_guidance.json"))
	assert.FileExists(t, filepath.Join(artDir, "template_stats.json"))

	stats, share := fuzzerObj.GuidanceStats()
	require.Len(t, stats, 1)
	assert.Equal(t, "vma-collapse", stats[0].ID)
	assert.Greater(t, share, 0.20)
}

func TestBuildPatchLineMapperScopingAndHeaderInlines(t *testing.T) {
	mod := &vminfo.KernelModule{Name: ""}
	cfg := &mgrconfig.Config{}
	cfg.Experimental.FocusAreas = []mgrconfig.FocusArea{
		{
			Name: symbolsArea,
			Filter: mgrconfig.CovFilterCfg{
				Functions: []string{"^mm_caller_of_header$"},
			},
			Weight: 6.0,
		},
	}
	impl := &coverbackend.Impl{
		Units: []*coverbackend.CompileUnit{
			{
				ObjectUnit: coverbackend.ObjectUnit{
					Name: "mm/khugepaged.c",
					PCs:  []uint64{0x1000, 0x1010, 0x1999},
				},
				Path:   "/build/mm/khugepaged.c",
				Module: mod,
			},
			{
				ObjectUnit: coverbackend.ObjectUnit{
					Name: "fs/ext4/inode.c",
					PCs:  []uint64{0x9999},
				},
				Path:   "/build/fs/ext4/inode.c",
				Module: mod,
			},
		},
		Symbols: []*coverbackend.Symbol{
			{
				ObjectUnit: coverbackend.ObjectUnit{
					Name: "mm_caller_of_header",
					PCs:  []uint64{0x2000},
				},
				Module: mod,
			},
			{
				ObjectUnit: coverbackend.ObjectUnit{
					Name: "ext4_unrelated",
					PCs:  []uint64{0x8888},
				},
				Module: mod,
			},
		},
		Symbolize: func(pcs map[*vminfo.KernelModule][]uint64) ([]*coverbackend.Frame, error) {
			// Verify unrelated symbol PC 0x8888 and unrelated fs/ext4/inode.c PC 0x9999 were excluded.
			assert.Equal(t, []uint64{0x1000, 0x1010, 0x1999, 0x2000}, pcs[mod])
			return []*coverbackend.Frame{
				{
					PC:       0x1000,
					Name:     "mm/khugepaged.c",
					FuncName: "collapse_modified",
					Range:    coverbackend.Range{StartLine: 10},
				},
				{
					PC:       0x1010,
					Name:     "mm/khugepaged.c",
					FuncName: "collapse_modified",
					Range:    coverbackend.Range{StartLine: 14},
				},
				{
					// Unrelated function in the same compile unit: must NOT enter mapper.allPCs!
					PC:       0x1999,
					Name:     "mm/khugepaged.c",
					FuncName: "unrelated_helper",
					Range:    coverbackend.Range{StartLine: 200},
				},
				{
					PC:       0x2000,
					Name:     "include/linux/huge_mm.h",
					FuncName: "huge_header_inline",
					Inline:   true,
					Range:    coverbackend.Range{StartLine: 30},
				},
			}, nil
		},
	}

	patch := []byte(`diff --git a/mm/khugepaged.c b/mm/khugepaged.c
--- a/mm/khugepaged.c
+++ b/mm/khugepaged.c
@@ -10,3 +10,4 @@ int collapse_modified(void)
+	x++;
diff --git a/include/linux/huge_mm.h b/include/linux/huge_mm.h
--- a/include/linux/huge_mm.h
+++ b/include/linux/huge_mm.h
@@ -29,3 +29,4 @@ static inline void huge_header_inline(void)
+	y++;
diff --git a/mm/macros.c b/mm/macros.c
--- a/mm/macros.c
+++ b/mm/macros.c
@@ -5,2 +5,3 @@
+	M1();
@@ -90,2 +91,3 @@
+	M2();
`)

	mapper, err := buildPatchLineMapperFromImpl(cfg, impl, [][]byte{patch})
	require.NoError(t, err)
	assert.Contains(t, mapper.allPCs, uint64(0x1000))
	assert.Contains(t, mapper.allPCs, uint64(0x1010))
	assert.Contains(t, mapper.allPCs, uint64(0x2000))
	assert.NotContains(t, mapper.allPCs, uint64(0x1999), "unrelated function PC must not enter allPCs")
	assert.NotContains(t, mapper.allPCs, uint64(0x8888), "unrelated symbol PC must not enter allPCs")

	// mm/macros.c has no symbolized functions, so its two distant hunks must stay separate windows.
	macroWindows := 0
	for _, w := range mapper.windows {
		if w.File == "mm/macros.c" {
			macroWindows++
		}
	}
	assert.Equal(t, 2, macroWindows)

	// Verify on-demand coverage resolution for an UNMODIFIED caller file & symbol.
	callerUnit := impl.Units[1] // fs/ext4/inode.c
	impl.Symbols = []*coverbackend.Symbol{
		{
			ObjectUnit: coverbackend.ObjectUnit{
				Name: "ext4_unmodified_caller",
				PCs:  []uint64{0x9999},
			},
			Module: mod,
			Unit:   callerUnit,
		},
		{
			ObjectUnit: coverbackend.ObjectUnit{
				Name: "kcov_disabled_helper",
				PCs:  nil,
			},
			Module: mod,
			Unit:   callerUnit,
		},
	}
	impl.Symbolize = func(pcs map[*vminfo.KernelModule][]uint64) ([]*coverbackend.Frame, error) {
		assert.Equal(t, []uint64{0x9999}, pcs[mod])
		return []*coverbackend.Frame{
			{
				PC:       0x9999,
				Name:     "fs/ext4/inode.c",
				FuncName: "ext4_unmodified_caller",
				Range:    coverbackend.Range{StartLine: 42},
			},
		}, nil
	}
	snap := mapper.NewCoverageSnapshot(map[uint64]struct{}{0x9999: {}})
	callerLoc := snap.FunctionLocation("ext4_unmodified_caller")
	require.True(t, callerLoc.Found)
	assert.False(t, callerLoc.Uninstrumented)
	assert.Equal(t, "fs/ext4/inode.c", callerLoc.File)
	assert.Equal(t, 39, callerLoc.StartLine)
	assert.Equal(t, 45, callerLoc.EndLine)
	callerCov, err := snap.FileLineCoverage("fs/ext4/inode.c")
	require.NoError(t, err)
	assert.True(t, callerCov[42])

	uninstLoc := snap.FunctionLocation("kcov_disabled_helper")
	assert.True(t, uninstLoc.Found)
	assert.True(t, uninstLoc.Uninstrumented)
	assert.Equal(t, "fs/ext4/inode.c", uninstLoc.File)
}

func TestHasVerifiedPatchedOnlyBug(t *testing.T) {
	store := &manager.DiffFuzzerStore{BasePath: t.TempDir()}
	assert.False(t, hasVerifiedPatchedOnlyBug(store))

	// 1. A flaky patched crash whose reproduction FAILED sets Status=Completed,
	// Base.Crashes=0, Patched.Crashes=1, Base.NotCrashed=false -> must NOT skip check-ins!
	flakyRep := &report.Report{Title: "WARNING: flaky crash"}
	store.PatchedCrashed(flakyRep)
	store.UpdateStatus(flakyRep.Title, manager.DiffBugStatusCompleted)
	store.SaveRepro(&manager.ReproResult{
		Crash: &manager.Crash{Report: flakyRep},
		Repro: nil,
	})
	assert.False(t, hasVerifiedPatchedOnlyBug(store))

	// 2. A bug whose reproducer changed title during reproduction (so the new title has
	// Patched.Crashes == 0, Patched.Repro != "", and Base.NotCrashed == true) MUST skip!
	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)
	reproProg, err := target.Deserialize([]byte("getpid()\n"), prog.Strict)
	require.NoError(t, err)

	origRep := &report.Report{Title: "KASAN: orig title"}
	store.PatchedCrashed(origRep)
	store.SaveRepro(&manager.ReproResult{
		Crash: &manager.Crash{Report: origRep},
		Repro: &repro.Result{
			Prog:   reproProg,
			Report: &report.Report{Title: "KASAN: minimized new title"},
		},
	})
	assert.False(t, hasVerifiedPatchedOnlyBug(store), "must wait until base verification completes")
	store.BaseNotCrashed("KASAN: minimized new title")
	assert.True(t, hasVerifiedPatchedOnlyBug(store))
}

type mockGuidanceProvider struct {
	turns [][]backend.Part
	idx   int
}

func (p *mockGuidanceProvider) Client(ctx context.Context) (backend.Client, error) {
	return p, nil
}

func (p *mockGuidanceProvider) Models(ctx context.Context) ([]string, error) {
	return []string{"mock-model"}, nil
}

func (p *mockGuidanceProvider) ResolveModels(category backend.ModelCategory) []string {
	return []string{"mock-model"}
}

func (p *mockGuidanceProvider) Close() error {
	return nil
}

func (p *mockGuidanceProvider) GenerateContent(ctx context.Context, model string,
	cfg *backend.GenerateConfig, history []*backend.Message) (*backend.GenerateResponse, error) {
	turn := p.idx
	p.idx++
	var parts []backend.Part
	if turn < len(p.turns) {
		parts = p.turns[turn]
	}
	return &backend.GenerateResponse{
		Parts:         parts,
		UsageMetadata: &backend.UsageMetadata{InputTokens: 300, OutputTokens: 80},
	}, nil
}

func TestExecutePatchGuidanceFlowNilCache(t *testing.T) {
	provider := &mockGuidanceProvider{
		turns: [][]backend.Part{
			{
				{
					FunctionCall: &backend.FunctionCall{
						ID:   "c1",
						Name: "set-results",
						Args: map[string]any{
							"Reasoning":    "test mprotect template",
							"KeepExisting": false,
							"Templates": []any{
								map[string]any{
									"ID":     "mprotect-t",
									"Intent": "call mprotect",
									"Steps": []any{
										map[string]any{
											"Syscall":             "mprotect",
											"UseResourceFromStep": -1,
											"UseVmaFromStep":      -1,
										},
									},
								},
							},
						},
					},
				},
			},
			{{Text: "Complete."}},
		},
	}

	gcfg := &GuidanceConfig{
		Provider: provider,
		Cache:    nil, // Cache==nil must use an ephemeral cache and never panic!
		Workdir:  t.TempDir(),
	}
	res, spans, err := executePatchGuidanceFlow(t.Context(), gcfg, ai.PatchGuidanceArgs{
		TargetArch:       "amd64",
		KernelSrc:        t.TempDir(),
		KernelConfig:     "",
		PatchDiff:        "diff --git a/mm/foo.c b/mm/foo.c\n",
		CoverageReport:   "(none)",
		CorpusPrograms:   "(none)",
		PreviousGuidance: "(initial check-in)",
		EnabledSyscalls:  []string{"mmap", "mprotect", "madvise"},
	}, 1)
	require.NoError(t, err)
	require.Len(t, res.Templates, 1)
	assert.Equal(t, "mprotect-t", res.Templates[0].ID)
	require.NotEmpty(t, spans)
	for i := 1; i < len(spans); i++ {
		assert.LessOrEqual(t, spans[i-1].Seq, spans[i].Seq, "spans must be ordered by Seq")
	}
}

func TestConfiguredEnabledSyscallsUncompletedConfig(t *testing.T) {
	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)
	cfg := &mgrconfig.Config{
		Derived: mgrconfig.Derived{Target: target},
	}
	cfg.EnabledSyscalls = []string{"mmap", "mprotect"}
	enabled := configuredEnabledSyscalls(cfg)
	assert.True(t, enabled[target.SyscallMap["mmap"]])
	assert.True(t, enabled[target.SyscallMap["mprotect"]])
	assert.False(t, enabled[target.SyscallMap["openat"]])
}

func TestTruncateCorpusProg(t *testing.T) {
	short := "mmap(0x0, 0x1000)\nclose(r0)\n"
	assert.Equal(t, short, truncateCorpusProg(short, 1024))

	long := strings.Repeat("getpid()\n", 100)
	got := truncateCorpusProg(long, 64)
	assert.Contains(t, got, "truncated,")
	assert.Less(t, len(got), len(long))
	assert.True(t, strings.HasPrefix(got, "getpid()\n"))
}

func TestCapPromptPatchDiff(t *testing.T) {
	small := "diff --git a/net/core/neighbour.c b/net/core/neighbour.c\n+int x;\n"
	assert.Equal(t, small, capPromptPatchDiff(small, 1024))

	// Oversized diff with Documentation/ and selftests drops non-kernel files first,
	// while preserving the commit header of a subsequent patch in a multi-patch series.
	docHunk := "diff --git a/Documentation/net.rst b/Documentation/net.rst\n" + strings.Repeat("+doc line\n", 100)
	nextPatch := "From 1234567890 Mon Sep 17 00:00:00 2001\nSubject: [PATCH 2/2] net: fix neigh\n---\n"
	kernHunk := "diff --git a/net/core/neighbour.c b/net/core/neighbour.c\n+int x;\n"
	trimmed := capPromptPatchDiff(docHunk+nextPatch+kernHunk, 384)
	assert.Contains(t, trimmed, "net/core/neighbour.c")
	assert.Contains(t, trimmed, "Subject: [PATCH 2/2] net: fix neigh")
	assert.Contains(t, trimmed, "omitted non-kernel diffs: Documentation/net.rst")
	assert.NotContains(t, trimmed, "+doc line")

	// Still-oversized kernel diff truncates cleanly and lists omitted files.
	big1 := "diff --git a/net/core/neighbour.c b/net/core/neighbour.c\n" + strings.Repeat("+line\n", 100)
	big2 := "diff --git a/net/ipv6/ndisc.c b/net/ipv6/ndisc.c\n+ndisc();\n"
	capped := capPromptPatchDiff(big1+big2, 200)
	assert.Contains(t, capped, "patch diff truncated:")
	assert.Contains(t, capped, "net/ipv6/ndisc.c")
}

func TestFormatPreviousGuidanceIncludesReasoningNotes(t *testing.T) {
	g := &prog.PatchGuidance{
		Templates: []*prog.CallTemplate{{ID: "t1", Intent: "cover foo"}},
	}
	stats := []fuzzer.TemplateStat{
		{
			ID:            "t1",
			Intent:        "cover foo",
			Steps:         []string{"socket$netlink", "sendmsg$netlink"},
			Execs:         1200,
			NewSignalHits: 3,
		},
	}
	prevTemplates := []ai.PatchGuidanceTemplate{
		{
			ID:     "t1",
			Intent: "cover foo",
			Steps: []ai.PatchGuidanceStep{
				{
					Syscall:             "socket$netlink",
					UseResourceFromStep: -1,
					UseVmaFromStep:      -1,
					Fields:              []ai.PatchGuidanceField{{Field: "proto", ConstExpr: "NETLINK_ROUTE"}},
				},
				{
					Syscall:             "sendmsg$netlink",
					UseResourceFromStep: 0,
					UseVmaFromStep:      -1,
					Async:               true,
					Fields: []ai.PatchGuidanceField{
						{Field: "flags", ConstExpr: "NLM_F_REQUEST", Bitmask: true},
						{Field: "dev", StrVal: "eth0"},
					},
				},
			},
		},
	}
	mediumNotes := strings.Repeat("Verified: VID=0xeb1a PID=0xe303 via em28xx_usb_probe\n", 60) // ~3 KB (< 8 KB)
	got := formatPreviousGuidance(g, stats, prevTemplates, 0.2, 2, mediumNotes)
	assert.Contains(t, got, "Active templates performance & definitions:")
	assert.Contains(t, got, `[0] socket$netlink {proto=NETLINK_ROUTE}`)
	assert.Contains(t, got, `[1] sendmsg$netlink res=0 async {flags=NLM_F_REQUEST(bitmask), dev="eth0"}`)
	assert.Contains(t, got, "Previous check-in analysis notes")
	assert.Contains(t, got, "VID=0xeb1a PID=0xe303")
	assert.NotContains(t, got, "... (truncated)")

	// Oversized reasoning (> 8 KB) is truncated cleanly.
	huge := strings.Repeat("note ", 2000)
	gotHuge := formatPreviousGuidance(g, nil, nil, 0.2, 2, huge)
	assert.Contains(t, gotHuge, "... (truncated)")
	assert.Less(t, len(gotHuge), len(huge))
}

func TestReadKernelConfigFallbackAndCompaction(t *testing.T) {
	buildDir := t.TempDir()
	objDir := filepath.Join(buildDir, "obj")
	require.NoError(t, os.MkdirAll(objDir, 0755))

	cfgBody := "#\n# Automatically generated file; DO NOT EDIT.\n#\n\nCONFIG_USB=y\n# CONFIG_FOO is not set\n"
	require.NoError(t, os.WriteFile(filepath.Join(buildDir, "kernel.config"), []byte(cfgBody), 0644))

	got := readKernelConfig(objDir)
	assert.Contains(t, got, "CONFIG_USB=y\n")
	assert.Contains(t, got, "# CONFIG_FOO is not set\n")
	assert.NotContains(t, got, "Automatically generated")

	// Direct .config inside KernelObj takes precedence when present.
	require.NoError(t, os.WriteFile(filepath.Join(objDir, ".config"), []byte("CONFIG_DIRECT=y\n"), 0644))
	assert.Equal(t, "CONFIG_DIRECT=y\n", readKernelConfig(objDir))
}

func TestIsTransientBlockedErr(t *testing.T) {
	assert.False(t, isTransientBlockedErr(nil))
	assert.False(t, isTransientBlockedErr(os.ErrInvalid))
	assert.True(t, isTransientBlockedErr(&os.PathError{Op: "request blocked: OTHER", Path: "gemini", Err: os.ErrClosed}))
	assert.True(t, isTransientBlockedErr(&backend.BlockedError{Err: errors.New("SAFETY")}))
	assert.True(t, isTransientBlockedErr(errors.New("SAFETY")))
}

func TestNextCheckInDelay(t *testing.T) {
	const iv = 30 * time.Minute
	assert.Equal(t, iv, nextCheckInDelay(iv, true, false, 0))
	assert.Equal(t, iv, nextCheckInDelay(iv, false, true, 1))
	assert.Equal(t, 5*time.Minute, nextCheckInDelay(iv, false, false, 1))
	assert.Equal(t, 10*time.Minute, nextCheckInDelay(iv, false, false, 2))
	assert.Equal(t, iv, nextCheckInDelay(iv, false, false, 3))
	assert.Equal(t, 2*time.Minute, nextCheckInDelay(2*time.Minute, false, false, 1))
}

func TestParsePatchHunkRanges(t *testing.T) {
	patch := []byte(`diff --git a/net/core/dev.c b/net/core/dev.c
--- a/net/core/dev.c
+++ b/net/core/dev.c
@@ -10,2 +10,4 @@ int foo(void)
+	a();
+	b();
@@ -18,1 +20 @@ int foo(void)
+	c();
@@ -100,2 +102,0 @@ int bar(void)
-	dead();
diff --git a/net/core/old.c b/net/core/old.c
--- a/net/core/old.c
+++ /dev/null
@@ -1,3 +0,0 @@
-gone
`)
	assert.Equal(t, map[string][]lineRange{
		"net/core/dev.c": {{start: 10, end: 13}, {start: 20, end: 20}, {start: 102, end: 102}},
	}, parsePatchHunkRanges([][]byte{patch}, 0))
	assert.Equal(t, map[string][]lineRange{
		"net/core/dev.c": {{start: 7, end: 23}, {start: 99, end: 105}},
	}, parsePatchHunkRanges([][]byte{patch}, 3))
}

func TestWriteArtifactFileAtomicStaging(t *testing.T) {
	base := t.TempDir()
	stageDir := filepath.Join(base, "llm-tmp")
	artDir := filepath.Join(base, "artifacts", "llm")
	require.NoError(t, os.MkdirAll(artDir, 0755))

	dst := filepath.Join(artDir, "checkin_1_guidance.json")
	require.NoError(t, writeArtifactJSON(stageDir, dst, map[string]string{"ok": "yes"}))

	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	assert.Contains(t, string(got), `"ok": "yes"`)

	stageEntries, err := os.ReadDir(stageDir)
	require.NoError(t, err)
	assert.Empty(t, stageEntries, "staging temp files must not linger after rename")

	artEntries, err := os.ReadDir(artDir)
	require.NoError(t, err)
	require.Len(t, artEntries, 1)
	assert.Equal(t, "checkin_1_guidance.json", artEntries[0].Name())
}

func TestScoreModifiedFileFallbackIgnoresUnmodifiedFiles(t *testing.T) {
	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)
	pMod, err := target.Deserialize([]byte("getpid()\n"), prog.Strict)
	require.NoError(t, err)
	pUnmod, err := target.Deserialize([]byte("gettid()\n"), prog.Strict)
	require.NoError(t, err)

	mapper := &patchLineMapper{
		modifiedFiles: map[string]bool{"mm/patched.c": true},
		linePCs: map[string]map[int][]uint64{
			"mm/patched.c": {10: {0x1000}},
			// Cached on-demand via read-source on an earlier check-in: must be ignored!
			"fs/open.c": {50: {0x2000}},
		},
	}
	items := []*corpus.Item{
		{Prog: pMod, Cover: []uint64{0x1000}},
		{Prog: pUnmod, Cover: []uint64{0x2000}},
	}
	scored := scoreModifiedFileFallback(items, mapper, map[*prog.Prog]bool{})
	require.Len(t, scored, 1)
	assert.Same(t, pMod, scored[0].prog)
}

func TestGuidanceReviewFixes(t *testing.T) {
	// 1. parsePatchHunkRanges must ignore "+++ " lines inside hunk bodies.
	patchWithPlusPlus := []byte(`diff --git a/net/foo.c b/net/foo.c
--- a/net/foo.c
+++ b/net/foo.c
@@ -10,2 +10,3 @@ void foo(void)
 	int x = 0;
+++ x;
 	return;
@@ -50,2 +51,3 @@ void bar(void)
 	int y = 0;
+	y++;
 	return;
`)
	ranges := parsePatchHunkRanges([][]byte{patchWithPlusPlus}, 0)
	require.Len(t, ranges["net/foo.c"], 2, "second hunk after +++ inside hunk body must not be dropped")
	assert.Equal(t, lineRange{start: 51, end: 53}, ranges["net/foo.c"][1])

	// 2. buildMapperWindows must chunk hunks > maxWindowLines instead of truncating the tail.
	bigRanges := map[string][]lineRange{
		"net/big.c": {{start: 10, end: 200}},
	}
	wins := buildMapperWindows([]string{"net/big.c"}, bigRanges, nil)
	require.GreaterOrEqual(t, len(wins), 2)
	assert.Equal(t, 10, wins[0].StartLine)
	assert.Equal(t, 200, wins[len(wins)-1].EndLine)

	// 3. formatPreviousGuidance must distinguish retry rounds when g == nil to avoid cache replay.
	p1 := formatPreviousGuidance(nil, nil, nil, 0, 1, "")
	p2 := formatPreviousGuidance(nil, nil, nil, 0, 2, "")
	assert.Equal(t, "(initial check-in)", p1)
	assert.NotEqual(t, p1, p2)
	assert.Contains(t, p2, "round #2")

	// 4. RunGuidanceDryRun must reject nil newCfg cleanly instead of panicking.
	_, err := RunGuidanceDryRun(t.Context(), nil, &GuidanceConfig{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "newCfg is nil")

	// 5. frameLineBounds must resolve out-of-line static header functions to the .h file.
	sym := &coverbackend.Symbol{
		ObjectUnit: coverbackend.ObjectUnit{Name: "helper_in_hdr"},
		Unit:       &coverbackend.CompileUnit{ObjectUnit: coverbackend.ObjectUnit{Name: "net/foo.c"}},
	}
	frames := []*coverbackend.Frame{
		{Name: "include/net/foo.h", Range: coverbackend.Range{StartLine: 42}},
		{Name: "include/net/foo.h", Range: coverbackend.Range{StartLine: 50}},
	}
	file, sLine, eLine, ok := frameLineBounds(sym, frames)
	require.True(t, ok)
	assert.Equal(t, "include/net/foo.h", file)
	assert.Equal(t, 39, sLine)
	assert.Equal(t, 53, eLine)
}
