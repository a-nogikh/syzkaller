// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/aflow/trajectory"
	"github.com/google/syzkaller/pkg/fuzzer"
	"github.com/google/syzkaller/pkg/manager/diff"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/prog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateLLMProviderValidation(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("GOOGLE_API_KEY", "")
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")

	_, err := createLLMProvider(t.Context(), "gemini", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "GEMINI_API_KEY")

	_, err = createLLMProvider(t.Context(), "vertex", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "GOOGLE_CLOUD_PROJECT")

	_, err = createLLMProvider(t.Context(), "unknown-provider", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported -llm-provider")
}

func TestAppendLLMSummary(t *testing.T) {
	dir := t.TempDir()
	statsFile := filepath.Join(dir, "template_stats.json")
	summary := diff.GuidanceSessionSummary{
		CheckIns: []diff.GuidanceCheckInStats{
			{Round: 1, InputTokens: 3500, OutputTokens: 400, OutputThoughtsTokens: 600},
			{Round: 2, InputTokens: 4200, OutputTokens: 300, OutputThoughtsTokens: 500},
		},
		FinalTemplateStats: []fuzzer.TemplateStat{
			{ID: "usb-em28xx", Intent: "match em28xx vendor/product", Execs: 450, NewSignalHits: 3},
		},
		FinalGuidedShare: 0.142,
	}
	require.NoError(t, osutil.WriteJSON(statsFile, summary))

	var buf bytes.Buffer
	appendLLMSummary(&buf, statsFile)
	text := buf.String()
	assert.Contains(t, text, "2 check-ins, tokens_in=7700, tokens_out=1800, final_share=14.2%")
	assert.Contains(t, text, "usb-em28xx: execs=450 new_signal_hits=3")
}

func TestNewGuidanceConfigCacheToggleAndDryRun(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "dummy-test-key")
	t.Setenv("GOOGLE_API_KEY", "")

	noCacheDir := filepath.Join(t.TempDir(), "should-not-exist")
	cfgNoCache, err := newGuidanceConfig(t.Context(), llmOptions{
		ProviderName: "gemini",
		CacheDir:     noCacheDir,
		CacheEnabled: false,
		Workdir:      t.TempDir(),
	})
	require.NoError(t, err)
	assert.Nil(t, cfgNoCache.Cache)
	_, err = os.Stat(noCacheDir)
	assert.True(t, os.IsNotExist(err))

	withCacheDir := filepath.Join(t.TempDir(), "llm-cache")
	cfgWithCache, err := newGuidanceConfig(t.Context(), llmOptions{
		ProviderName: "gemini",
		CacheDir:     withCacheDir,
		CacheEnabled: true,
		Workdir:      t.TempDir(),
	})
	require.NoError(t, err)
	assert.NotNil(t, cfgWithCache.Cache)
	assert.DirExists(t, withCacheDir)

	// Verify runDryRunAndLog writes dry_run_summary.json and checkin_1 artifacts cleanly.
	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)
	artDir := filepath.Join(t.TempDir(), "dry-run-artifacts")
	patchedCfg := &mgrconfig.Config{
		Derived: mgrconfig.Derived{
			Target:   target,
			Syscalls: []int{target.SyscallMap["mmap"].ID, target.SyscallMap["madvise"].ID},
		},
	}
	patchedCfg.TargetOS = "linux"
	patchedCfg.TargetArch = "amd64"
	patchedCfg.KernelSrc = t.TempDir()
	dryCfg := &diff.GuidanceConfig{
		ArtifactsDir: artDir,
		Patches:      [][]byte{[]byte("diff --git a/mm/foo.c b/mm/foo.c\n")},
		RunFlow: func(ctx context.Context, args ai.PatchGuidanceArgs, round int) (
			ai.PatchGuidanceResult, []*trajectory.Span, error) {
			return ai.PatchGuidanceResult{
				Reasoning: "dry-run test policy",
				Templates: []ai.PatchGuidanceTemplate{
					{
						ID:     "dry-mmap",
						Intent: "map and advise",
						Steps: []ai.PatchGuidanceStep{
							{Syscall: "mmap", UseResourceFromStep: -1, UseVmaFromStep: -1},
							{Syscall: "madvise", UseResourceFromStep: -1, UseVmaFromStep: 0},
						},
					},
				},
			}, nil, nil
		},
	}
	require.NoError(t, runDryRunAndLog(t.Context(), patchedCfg, dryCfg))
	assert.FileExists(t, filepath.Join(artDir, "dry_run_summary.json"))
	assert.FileExists(t, filepath.Join(artDir, "checkin_1_prompt.txt"))
	assert.FileExists(t, filepath.Join(artDir, "checkin_1_guidance.json"))
	assert.FileExists(t, filepath.Join(artDir, "checkin_1_samples.syz"))
}
