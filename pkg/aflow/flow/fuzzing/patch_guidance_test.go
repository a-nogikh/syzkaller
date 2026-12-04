// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package fuzzing

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/aflow/backend"
	"github.com/google/syzkaller/pkg/aflow/trajectory"
	"github.com/google/syzkaller/prog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPatchGuidanceFlowRegisteredAndToolsWork(t *testing.T) {
	flow := aflow.Flows[string(ai.WorkflowPatchGuidance)]
	require.NotNil(t, flow)

	state := syscallToolState{
		TargetArch:      "amd64",
		EnabledSyscalls: []string{"mmap", "mprotect", "madvise", "munmap", "openat", "close"},
	}
	searchRes, err := searchEnabledSyscalls(nil, state, searchSyscallsArgs{Pattern: "^mmap$|^madvise$"})
	require.NoError(t, err)
	assert.Contains(t, searchRes.Matches, "mmap(")
	assert.Contains(t, searchRes.Matches, "madvise(")
	assert.NotContains(t, searchRes.Matches, "openat(")

	descRes, err := describeEnabledSyscall(nil, state, describeSyscallArgs{
		Syscalls: []string{"madvise", "mmap"},
	})
	require.NoError(t, err)
	assert.Contains(t, descRes.Description, "advice")
	assert.Contains(t, descRes.Description, "MADV_")
	assert.Contains(t, descRes.Description, "Syscall: mmap")

	_, err = describeEnabledSyscall(nil, state, describeSyscallArgs{Syscall: "madvise$nonexistent"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "madvise")
}

func TestCompilePatchGuidanceValidation(t *testing.T) {
	target, enabled, err := resolveTargetAndEnabled("amd64", []string{"mmap", "mprotect", "madvise", "munmap"})
	require.NoError(t, err)

	compiled, err := CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning: "Collapse RW anon mapping while racing munmap.",
		Templates: []ai.PatchGuidanceTemplate{
			{
				ID:     "vma-collapse",
				Intent: "hit collapse_pte_mapped_thp",
				Steps: []ai.PatchGuidanceStep{
					{
						Syscall:             "mmap",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields: []ai.PatchGuidanceField{
							{Field: "prot", ConstExpr: "PROT_READ|PROT_WRITE", Bitmask: true},
						},
					},
					{
						Syscall:             "madvise",
						UseResourceFromStep: -1,
						UseVmaFromStep:      0,
						Fields: []ai.PatchGuidanceField{
							{Field: "advice", ConstExpr: "MADV_COLLAPSE"},
						},
					},
				},
			},
		},
	})
	require.NoError(t, err)
	require.NotNil(t, compiled)
	require.Len(t, compiled.Templates, 1)
	assert.Len(t, compiled.Templates[0].Steps, 2)
	assert.Equal(t, target.ConstMap["MADV_COLLAPSE"], compiled.Templates[0].Steps[1].Fields[0].IntVal)

	// KeepExisting returns nil guidance without error.
	keep, err := CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning:    "Current templates are still yielding signal.",
		KeepExisting: true,
	})
	require.NoError(t, err)
	assert.Nil(t, keep)

	// Unknown field produces actionable BadCallError listing valid fields.
	_, err = CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning: "bad field test",
		Templates: []ai.PatchGuidanceTemplate{
			{
				ID:     "bad-field",
				Intent: "test",
				Steps: []ai.PatchGuidanceStep{
					{
						Syscall:             "madvise",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields:              []ai.PatchGuidanceField{{Field: "bogus_arg", ConstExpr: "0x1"}},
					},
				},
			},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "advice")

	// Disabled syscall produces actionable BadCallError.
	_, err = CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning: "disabled call test",
		Templates: []ai.PatchGuidanceTemplate{
			{
				ID:     "bad-call",
				Intent: "test",
				Steps: []ai.PatchGuidanceStep{
					{Syscall: "openat", UseResourceFromStep: -1, UseVmaFromStep: -1},
				},
			},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not enabled")

	// Empty policy with KeepExisting=false must be rejected.
	_, err = CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning: "forgot all fields",
	})
	require.Error(t, err)

	// Scalar field with empty ConstExpr and StrVal must be rejected, whereas a union
	// branch selector with empty ConstExpr/StrVal must succeed.
	_, err = CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning: "empty scalar constraint",
		Templates: []ai.PatchGuidanceTemplate{
			{
				ID:     "bad-empty-field",
				Intent: "test",
				Steps: []ai.PatchGuidanceStep{
					{
						Syscall:             "madvise",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields:              []ai.PatchGuidanceField{{Field: "advice"}},
					},
				},
			},
		},
	})
	require.Error(t, err)

	nlTarget, nlEnabled, err := resolveTargetAndEnabled("amd64", []string{
		"sendmsg$nl_route_sched", "syz_mount_image$ext4",
	})
	require.NoError(t, err)
	nlCompiled, err := CompilePatchGuidance(nlTarget, nlEnabled, ai.PatchGuidanceResult{
		Reasoning: "select newqdisc union branch",
		Templates: []ai.PatchGuidanceTemplate{
			{
				ID:     "nl-union",
				Intent: "switch netlink union branch",
				Steps: []ai.PatchGuidanceStep{
					{
						Syscall:             "sendmsg$nl_route_sched",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields:              []ai.PatchGuidanceField{{Field: "newqdisc"}},
					},
				},
			},
		},
	})
	require.NoError(t, err)
	require.NotNil(t, nlCompiled)
}

type scriptedProvider struct {
	turns [][]backend.Part
	idx   int
}

func (p *scriptedProvider) Client(ctx context.Context) (backend.Client, error) {
	return p, nil
}

func (p *scriptedProvider) Models(ctx context.Context) ([]string, error) {
	return []string{"mock-core-model"}, nil
}

func (p *scriptedProvider) ResolveModels(category backend.ModelCategory) []string {
	return []string{"mock-core-model"}
}

func (p *scriptedProvider) Close() error {
	return nil
}

func (p *scriptedProvider) GenerateContent(ctx context.Context, model string,
	cfg *backend.GenerateConfig, history []*backend.Message) (*backend.GenerateResponse, error) {
	turn := p.idx
	p.idx++
	var parts []backend.Part
	if turn < len(p.turns) {
		parts = p.turns[turn]
	}
	return &backend.GenerateResponse{
		Parts: parts,
		UsageMetadata: &backend.UsageMetadata{
			InputTokens:  500,
			OutputTokens: 120,
		},
	}, nil
}

func TestPatchGuidanceFlowExecuteEndToEnd(t *testing.T) {
	flow := aflow.Flows[string(ai.WorkflowPatchGuidance)]
	require.NotNil(t, flow)

	// Verify describe-enabled-syscall reaches deep netlink union branches at depth 5.
	desc, err := describeEnabledSyscall(nil, syscallToolState{
		TargetArch:      "amd64",
		EnabledSyscalls: []string{"sendmsg$nl_route_sched"},
	}, describeSyscallArgs{Syscall: "sendmsg$nl_route_sched"})
	require.NoError(t, err)
	assert.Contains(t, desc.Description, "newqdisc")

	provider := &scriptedProvider{
		turns: [][]backend.Part{
			// Turn 1: agent calls search-enabled-syscalls and describe-enabled-syscall.
			{
				{
					FunctionCall: &backend.FunctionCall{
						ID:   "call-1",
						Name: "search-enabled-syscalls",
						Args: map[string]any{"Pattern": "madvise|mmap"},
					},
				},
				{
					FunctionCall: &backend.FunctionCall{
						ID:   "call-2",
						Name: "describe-enabled-syscall",
						Args: map[string]any{"Syscall": "madvise"},
					},
				},
			},
			// Turn 2: agent illegally tries KeepExisting=true on initial check-in -> rejected!
			{
				{
					FunctionCall: &backend.FunctionCall{
						ID:   "call-3",
						Name: "set-results",
						Args: map[string]any{
							"Reasoning":    "try keep existing on round 1",
							"KeepExisting": true,
						},
					},
				},
			},
			// Turn 3: agent recovers from validation feedback and submits a valid template.
			{
				{
					FunctionCall: &backend.FunctionCall{
						ID:   "call-4",
						Name: "set-results",
						Args: map[string]any{
							"Reasoning":    "map RW VMA and collapse",
							"KeepExisting": false,
							"Templates": []any{
								map[string]any{
									"ID":     "vma-collapse",
									"Intent": "hit collapse_pte_mapped_thp",
									"Steps": []any{
										map[string]any{
											"Syscall":             "mmap",
											"UseResourceFromStep": -1,
											"UseVmaFromStep":      -1,
										},
										map[string]any{
											"Syscall":             "madvise",
											"UseResourceFromStep": -1,
											"UseVmaFromStep":      0,
											"Fields": []any{
												map[string]any{
													"Field":     "advice",
													"ConstExpr": "MADV_COLLAPSE",
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	workdir := t.TempDir()
	cache, err := aflow.NewCache(filepath.Join(workdir, "cache"), 16<<20)
	require.NoError(t, err)

	out, err := flow.Execute(t.Context(), map[string]any{
		"TargetArch":       "amd64",
		"KernelSrc":        workdir,
		"KernelConfig":     "CONFIG_TRANSPARENT_HUGEPAGE=y\n",
		"PatchDiff":        "diff --git a/mm/khugepaged.c b/mm/khugepaged.c\n",
		"CoverageReport":   "(0 / 4 covered)",
		"CorpusPrograms":   "(none)",
		"PreviousGuidance": "(initial check-in)",
		"EnabledSyscalls":  []string{"mmap", "mprotect", "madvise", "munmap"},
	}, aflow.ExecuteOptions{
		Provider: provider,
		Workdir:  workdir,
		Cache:    cache,
		OnEvent:  func(*trajectory.Span) error { return nil },
	})
	require.NoError(t, err)
	assert.Equal(t, 3, provider.idx, "agent must retry after KeepExisting=true rejection on round 1")
	assert.Equal(t, false, out["KeepExisting"])
	assert.Len(t, out["Templates"], 1)
}

type stubLineCovProvider struct {
	files map[string]map[int]bool
	funcs map[string]FunctionLocation
}

func (s *stubLineCovProvider) FileLineCoverage(relFile string) (map[int]bool, error) {
	return s.files[relFile], nil
}

func (s *stubLineCovProvider) FunctionLocation(funcName string) FunctionLocation {
	return s.funcs[funcName]
}

func TestKernelSrcFilesystemTools(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "mm"), 0755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, ".git"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, ".git", "HEAD"), []byte("target_sym_hidden\n"), 0644))
	rmapSrc := `line1
int target_sym(void)
{
	if (cond)
		return 1;
	return 0;
}
`
	require.NoError(t, os.WriteFile(filepath.Join(root, "mm", "rmap.c"), []byte(rmapSrc), 0644))

	st := srcToolState{KernelSrc: root}

	grepRes, err := grepKernelFiles(nil, st, grepFilesArgs{
		Expression:   "target_sym",
		PathPrefixes: []string{"mm/"},
	})
	require.NoError(t, err)
	assert.Contains(t, grepRes.Output, "mm/rmap.c:2:int target_sym(void)")
	assert.NotContains(t, grepRes.Output, ".git")

	// Directory passed to read-source must return a recoverable BadCallError (not fatal EISDIR).
	_, err = readKernelSource(nil, st, readSourceArgs{File: "mm", FirstLine: 1, LineCount: 5})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "directory")

	// Symlink pointing outside KernelSrc must be blocked in both read-source and grep-files.
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	require.NoError(t, os.WriteFile(secretFile, []byte("secret_escape_marker\n"), 0644))
	require.NoError(t, os.Symlink(secretFile, filepath.Join(root, "mm", "escape.c")))
	_, err = readKernelSource(nil, st, readSourceArgs{File: "mm/escape.c", FirstLine: 1, LineCount: 5})
	require.Error(t, err)
	escapeGrep, err := grepKernelFiles(nil, st, grepFilesArgs{Expression: "secret_escape_marker"})
	require.NoError(t, err)
	assert.Equal(t, "no matches", escapeGrep.Output)

	_, err = grepKernelFiles(nil, st, grepFilesArgs{
		Expression:   "target_sym",
		PathPrefixes: []string{"../etc"},
	})
	require.Error(t, err)

	cov := &stubLineCovProvider{
		files: map[string]map[int]bool{
			"mm/rmap.c": {4: true, 5: false, 6: true},
		},
		funcs: map[string]FunctionLocation{
			"target_sym": {File: "mm/rmap.c", StartLine: 2, EndLine: 7, Found: true},
			"no_kcov_fn": {File: "mm/rmap.c", Found: true, Uninstrumented: true},
		},
	}
	actx := &aflow.Context{Context: WithLineCoverage(t.Context(), cov)}
	readRes, err := readKernelSource(actx, st, readSourceArgs{Function: "target_sym"})
	require.NoError(t, err)
	assert.Contains(t, readRes.Location, "mm/rmap.c:2..7 (2 / 3 instrumented lines covered) (target_sym)")
	assert.Contains(t, readRes.Contents, "[+]     4 | \tif (cond)")
	assert.Contains(t, readRes.Contents, "[!]     5 | \t\treturn 1;")
	assert.Contains(t, readRes.Contents, "[+]     6 | \treturn 0;")

	// Uninstrumented symbol must clearly tell the agent there are NO KCOV callbacks.
	_, err = readKernelSource(actx, st, readSourceArgs{Function: "no_kcov_fn"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NO KCOV coverage callbacks")

	// Reading an uninstrumented line range must explain that absence of [+] does not mean uncovered.
	noCovRes, err := readKernelSource(actx, st, readSourceArgs{File: "mm/rmap.c", FirstLine: 1, LineCount: 2})
	require.NoError(t, err)
	assert.Contains(t, noCovRes.Location, "NO KCOV coverage callbacks")

	_, err = readKernelSource(actx, st, readSourceArgs{File: "../etc/passwd", FirstLine: 1, LineCount: 5})
	require.Error(t, err)
}

func TestCompilePatchGuidanceRejectsAbsoluteFilename(t *testing.T) {
	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)
	enabled := map[*prog.Syscall]bool{
		target.SyscallMap["openat"]:        true,
		target.SyscallMap["openat$sysctl"]: true,
	}

	makeOpen := func(id, syscall string) ai.PatchGuidanceResult {
		return ai.PatchGuidanceResult{
			Reasoning: "test ksm path",
			Templates: []ai.PatchGuidanceTemplate{
				{
					ID:     id,
					Intent: "enable ksm",
					Steps: []ai.PatchGuidanceStep{
						{
							Syscall:             syscall,
							Fields:              []ai.PatchGuidanceField{{Field: "file", StrVal: "/sys/kernel/mm/ksm/run"}},
							UseResourceFromStep: -1,
							UseVmaFromStep:      -1,
						},
					},
				},
			},
		}
	}

	// Plain openat with absolute /sys/... path must be rejected with actionable hint.
	_, err = CompilePatchGuidance(target, enabled, makeOpen("bad-openat", "openat"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "openat$sysctl")

	// openat$sysctl uses BufferString (not BufferFilename) so "/sys/kernel/mm/ksm/run" is accepted!
	g, err := CompilePatchGuidance(target, enabled, makeOpen("good-ksm", "openat$sysctl"))
	require.NoError(t, err)
	require.Len(t, g.Templates, 1)
}

func TestDescribeEnabledSyscallCapsOutputSize(t *testing.T) {
	st := syscallToolState{
		TargetArch: "amd64",
		EnabledSyscalls: []string{
			"ioctl$VIDIOC_S_FMT",
			"ioctl$VIDIOC_QBUF",
			"syz_usb_connect",
		},
	}
	res, err := describeEnabledSyscall(nil, st, describeSyscallArgs{
		Syscalls: st.EnabledSyscalls,
	})
	require.NoError(t, err)
	assert.LessOrEqual(t, len(res.Description), maxDescribeTotalBytes+1024)
	assert.Contains(t, res.Description, "Syscall: ioctl$VIDIOC_S_FMT")
	assert.Contains(t, res.Description, "Syscall: syz_usb_connect")
	assert.Contains(t, res.Description, "idVendor")
}

func TestUsesRE2OnlySyntaxAndFallback(t *testing.T) {
	assert.False(t, usesRE2OnlySyntax(`foo_bar|baz_qux`))
	assert.False(t, usesRE2OnlySyntax(`^static int [a-z_]+\(`))
	assert.False(t, usesRE2OnlySyntax(`\\d`)) // escaped backslash + literal d
	assert.False(t, usesRE2OnlySyntax(`foo[0-9]{1,3}`))
	assert.True(t, usesRE2OnlySyntax(`\bfoo\b`))
	assert.True(t, usesRE2OnlySyntax(`val_\d+`))
	assert.True(t, usesRE2OnlySyntax(`^\treturn`))
	assert.True(t, usesRE2OnlySyntax(`\Qfoo(bar)\E`))
	assert.True(t, usesRE2OnlySyntax(`a+?b`))
	assert.True(t, usesRE2OnlySyntax(`a*?b`))
	assert.True(t, usesRE2OnlySyntax(`a??b`))
	assert.True(t, usesRE2OnlySyntax(`a{2,4}?b`))
	assert.True(t, usesRE2OnlySyntax(`[a-z\-]+`))
	assert.True(t, usesRE2OnlySyntax(`(?i)md_alloc`))
	assert.True(t, usesRE2OnlySyntax(`(?:foo|bar)`))
	assert.True(t, usesRE2OnlySyntax(`\<foo\>`))
	assert.True(t, usesRE2OnlySyntax(`struct foo {`))

	// Even when KernelSrc has a .git directory, RE2-only patterns must fall back to the
	// Go regexp walker and match accurately instead of failing or matching literals in POSIX ERE.
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".git"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sample.c"),
		[]byte("int MD_Alloc_42(void) {\n\treturn 0;\n}\n"), 0644))

	res, err := grepKernelFiles(nil, srcToolState{KernelSrc: dir}, grepFilesArgs{
		Expression: `(?i)\bmd_alloc_\d+\b`,
	})
	require.NoError(t, err)
	assert.Contains(t, res.Output, "sample.c:1:int MD_Alloc_42(void)")

	tabRes, err := grepKernelFiles(nil, srcToolState{KernelSrc: dir}, grepFilesArgs{
		Expression: `^\treturn 0;`,
	})
	require.NoError(t, err)
	assert.Contains(t, tabRes.Output, "sample.c:2:\treturn 0;")
}

func TestCompilePatchGuidanceBatchesErrorsAndAcceptsQuotedConsts(t *testing.T) {
	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)
	enabled := map[*prog.Syscall]bool{
		target.SyscallMap["mmap"]:    true,
		target.SyscallMap["madvise"]: true,
	}

	// Multiple errors across templates and steps must be returned together in a single BadCallError.
	_, err = CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning: "test batching",
		Templates: []ai.PatchGuidanceTemplate{
			{
				ID:     "t1",
				Intent: "bad field and bad const",
				Steps: []ai.PatchGuidanceStep{
					{
						Syscall: "mmap",
						Fields: []ai.PatchGuidanceField{
							{Field: "no_such_field", ConstExpr: "0x1"},
							{Field: "prot", ConstExpr: "NO_SUCH_CONST"},
						},
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
					},
				},
			},
			{
				ID:     "t2",
				Intent: "bad syscall",
				Steps: []ai.PatchGuidanceStep{
					{
						Syscall:             "not_enabled_syscall",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
					},
				},
			},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no_such_field")
	assert.Contains(t, err.Error(), "NO_SUCH_CONST")
	assert.Contains(t, err.Error(), "not_enabled_syscall")

	// Quoted constant expressions (e.g. "\"PROT_READ\"" or "\"0x4000\"") must compile cleanly.
	g, err := CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning: "test quoted constants",
		Templates: []ai.PatchGuidanceTemplate{
			{
				ID:     "t-quoted",
				Intent: "quoted consts",
				Steps: []ai.PatchGuidanceStep{
					{
						Syscall: "mmap",
						Fields: []ai.PatchGuidanceField{
							{Field: "prot", ConstExpr: `"PROT_READ"`},
							{Field: "len", ConstExpr: `"0x4000"`},
						},
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
					},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Len(t, g.Templates, 1)
}

func TestCompilePatchGuidanceStrValAndSchemaHints(t *testing.T) {
	target, enabled, err := resolveTargetAndEnabled("amd64", []string{
		"ioctl$sock_SIOCGIFINDEX",
		"ioctl$sock_inet_SIOCSIFFLAGS",
		"openat",
		"sendto$inet",
		"sendmsg$nl_route",
		"setsockopt$MRT_ADD_VIF",
	})
	require.NoError(t, err)

	// 1. Empty-quoted ConstExpr with StrVal, redundant ConstExpr matching StrVal,
	//    ConstExpr string on buffer-only field, and union branch in ConstExpr on enclosing field.
	g, err := CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning: "test string/const and union normalization",
		Templates: []ai.PatchGuidanceTemplate{
			{
				ID:     "str-and-union",
				Intent: "normalize buffer ConstExpr and union branch",
				Steps: []ai.PatchGuidanceStep{
					{
						Syscall:             "ioctl$sock_inet_SIOCSIFFLAGS",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields: []ai.PatchGuidanceField{
							{Field: "ifr_ifrn", ConstExpr: `""`, StrVal: "gprs0"},
						},
					},
					{
						Syscall:             "ioctl$sock_SIOCGIFINDEX",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields: []ai.PatchGuidanceField{
							{Field: "ifr_ifrn", ConstExpr: `"lo"`, StrVal: "lo"},
						},
					},
					{
						Syscall:             "ioctl$sock_SIOCGIFINDEX",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields: []ai.PatchGuidanceField{
							{Field: "ifr_ifrn", ConstExpr: `"gre0"`},
						},
					},
					{
						Syscall:             "sendto$inet",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields: []ai.PatchGuidanceField{
							{Field: "addr", ConstExpr: "loopback"},
						},
					},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Len(t, g.Templates, 1)
	steps := g.Templates[0].Steps
	require.Len(t, steps, 4)
	assert.Equal(t, prog.FieldConstraint{Field: "ifr_ifrn", StrVal: "gprs0"}, steps[0].Fields[0])
	assert.Equal(t, prog.FieldConstraint{Field: "ifr_ifrn", StrVal: "lo"}, steps[1].Fields[0])
	assert.Equal(t, prog.FieldConstraint{Field: "ifr_ifrn", StrVal: "gre0"}, steps[2].Fields[0])
	assert.Equal(t, prog.FieldConstraint{Field: "loopback"}, steps[3].Fields[0])

	// 2. Quoted absolute path in ConstExpr on plain openat must immediately hit the sandbox-filename check.
	openatRes := ai.PatchGuidanceResult{
		Reasoning: "openat const path",
		Templates: []ai.PatchGuidanceTemplate{{
			ID:     "openat-const",
			Intent: "test filename check",
			Steps: []ai.PatchGuidanceStep{{
				Syscall:             "openat",
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
				Fields:              []ai.PatchGuidanceField{{Field: "file", ConstExpr: `"/dev/vhost-scsi"`}},
			}},
		}},
	}
	_, err = CompilePatchGuidance(target, enabled, openatRes)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plain filename fields reject absolute/escaping paths")
	assert.Contains(t, err.Error(), "openat$sysctl")

	// 3. Dotted field paths and union branch on unrelated field produce targeted hints.
	_, err = CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning: "test dotted and union hints",
		Templates: []ai.PatchGuidanceTemplate{
			{
				ID:     "hints",
				Intent: "test hints",
				Steps: []ai.PatchGuidanceStep{
					{
						Syscall:             "setsockopt$MRT_ADD_VIF",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields:              []ai.PatchGuidanceField{{Field: "val.vifc_vifi", ConstExpr: "0x1"}},
					},
					{
						Syscall:             "sendmsg$nl_route",
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
						Fields: []ai.PatchGuidanceField{
							{Field: "f", ConstExpr: "newlink"},
							{Field: "msg.newlink.flags", ConstExpr: "0x1"},
						},
					},
				},
			},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `pass leaf field name "vifc_vifi" directly`)
	assert.Contains(t, err.Error(), `"newlink" is a union branch; pass Field="newlink" with empty ConstExpr`)
	assert.Contains(t, err.Error(), `pass leaf field name "flags" directly`)
	assert.Contains(t, err.Error(), `select union branch(es) "newlink"`)

	// 4. KeepExisting=true with non-empty Templates and StrVal on non-buffer field must be rejected.
	_, err = CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
		Reasoning:    "contradictory keep existing",
		KeepExisting: true,
		Templates: []ai.PatchGuidanceTemplate{{
			ID:     "t",
			Intent: "test",
			Steps:  []ai.PatchGuidanceStep{{Syscall: "openat", UseResourceFromStep: -1, UseVmaFromStep: -1}},
		}},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "KeepExisting=true")

	singleFieldErr := func(id, syscall string, field ai.PatchGuidanceField) error {
		_, err := CompilePatchGuidance(target, enabled, ai.PatchGuidanceResult{
			Reasoning: "test " + id,
			Templates: []ai.PatchGuidanceTemplate{{
				ID:     id,
				Intent: "test",
				Steps: []ai.PatchGuidanceStep{{
					Syscall:             syscall,
					UseResourceFromStep: -1,
					UseVmaFromStep:      -1,
					Fields:              []ai.PatchGuidanceField{field},
				}},
			}},
		})
		return err
	}

	err = singleFieldErr("t-str-int", "openat", ai.PatchGuidanceField{Field: "flags", StrVal: "O_RDONLY"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "StrVal is only supported on string/buffer fields")

	// 5. Unknown field suggestions on large netlink syscalls should prioritize similar names.
	err = singleFieldErr("nl-rta", "sendmsg$nl_route", ai.PatchGuidanceField{Field: "RTAX_CWND", ConstExpr: "0x1"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "RTA_")
}
