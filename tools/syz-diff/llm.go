// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/aflow/backend"
	"github.com/google/syzkaller/pkg/aflow/backend/gemini"
	_ "github.com/google/syzkaller/pkg/aflow/flow"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/manager/diff"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
)

const defaultLLMCacheSize = 1 << 30 // 1 GiB

type llmOptions struct {
	ProviderName string
	Model        string
	CacheDir     string
	CacheEnabled bool
	Workdir      string
	ArtifactsDir string
	Patches      [][]byte
	Debug        bool
}

func newGuidanceConfig(ctx context.Context, opts llmOptions) (*diff.GuidanceConfig, error) {
	provider, err := createLLMProvider(ctx, opts.ProviderName, opts.Model)
	if err != nil {
		return nil, err
	}
	var aflowCache *aflow.Cache
	if opts.CacheEnabled && opts.CacheDir != "" {
		if err := osutil.MkdirAll(opts.CacheDir); err != nil {
			return nil, fmt.Errorf("failed to create LLM cache dir: %w", err)
		}
		aflowCache, err = aflow.NewCache(opts.CacheDir, defaultLLMCacheSize)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize LLM cache: %w", err)
		}
	}
	return &diff.GuidanceConfig{
		Provider:     provider,
		Cache:        aflowCache,
		Workdir:      opts.Workdir,
		ArtifactsDir: opts.ArtifactsDir,
		Patches:      opts.Patches,
		InitialDelay: diff.DefaultGuidanceInitialDelay,
		Interval:     diff.DefaultGuidanceInterval,
		Debug:        opts.Debug,
	}, nil
}

func createLLMProvider(ctx context.Context, providerName, model string) (backend.Provider, error) {
	switch strings.ToLower(strings.TrimSpace(providerName)) {
	case "", "gemini":
		apiKeys := gemini.ParseAPIKeys(cmp.Or(os.Getenv("GOOGLE_API_KEY"), os.Getenv("GEMINI_API_KEY")))
		if len(apiKeys) == 0 {
			return nil, fmt.Errorf(
				"-llm with -llm-provider=gemini requires GEMINI_API_KEY or GOOGLE_API_KEY in environment")
		}
		provider, err := gemini.NewProvider(ctx, gemini.Config{
			ModelOverride: model,
			APIKeys:       apiKeys,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to initialize Gemini provider: %w", err)
		}
		return provider, nil
	case "vertex":
		project := os.Getenv("GOOGLE_CLOUD_PROJECT")
		if project == "" {
			return nil, fmt.Errorf("-llm-provider=vertex requires GOOGLE_CLOUD_PROJECT in environment")
		}
		location := cmp.Or(os.Getenv("GOOGLE_CLOUD_REGION"), "global")
		provider, err := gemini.NewProvider(ctx, gemini.Config{
			ModelOverride:  model,
			VertexProject:  project,
			VertexLocation: location,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to initialize Vertex provider: %w", err)
		}
		return provider, nil
	default:
		return nil, fmt.Errorf("unsupported -llm-provider %q (expected 'gemini' or 'vertex')", providerName)
	}
}

func runDryRunAndLog(ctx context.Context, patchedCfg *mgrconfig.Config, gcfg *diff.GuidanceConfig) error {
	log.Logf(0, "running offline LLM guidance dry-run (artifacts: %s)...", gcfg.ArtifactsDir)
	res, err := diff.RunGuidanceDryRun(ctx, patchedCfg, gcfg)
	if err != nil {
		return err
	}
	if gcfg.ArtifactsDir != "" {
		summaryFile := filepath.Join(gcfg.ArtifactsDir, "dry_run_summary.json")
		if err := osutil.WriteJSON(summaryFile, res); err != nil {
			log.Errorf("failed to write %s: %v", summaryFile, err)
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "LLM dry-run complete in %dms (llm_calls=%d tool_calls=%d tokens_in=%d tokens_out=%d thoughts=%d)\n",
		res.Stats.DurationMs, res.Stats.LLMCalls, res.Stats.ToolCalls,
		res.Stats.InputTokens, res.Stats.OutputTokens, res.Stats.OutputThoughtsTokens)
	fmt.Fprintf(&sb, "Reasoning: %s\n", res.Result.Reasoning)
	for i, t := range res.Result.Templates {
		var steps []string
		for _, st := range t.Steps {
			steps = append(steps, st.Syscall)
		}
		fmt.Fprintf(&sb, "Template %d [%s]: %s -> %s\n", i+1, t.ID, t.Intent, strings.Join(steps, " -> "))
	}
	if len(res.SamplePrograms) > 0 {
		fmt.Fprintf(&sb, "Instantiated %d sample programs (saved to %s/checkin_1_samples.syz):\n%s\n",
			len(res.SamplePrograms), gcfg.ArtifactsDir, res.SamplePrograms[0])
	}
	log.Logf(0, "%s", sb.String())
	return nil
}

func appendLLMSummary(buf *bytes.Buffer, statsFile string) {
	data, err := os.ReadFile(statsFile)
	if err != nil {
		return
	}
	var summary diff.GuidanceSessionSummary
	if err := json.Unmarshal(data, &summary); err != nil {
		return
	}
	if len(summary.CheckIns) == 0 && len(summary.FinalTemplateStats) == 0 {
		return
	}
	totalIn, totalOut := 0, 0
	for _, ci := range summary.CheckIns {
		totalIn += ci.InputTokens
		totalOut += ci.OutputTokens + ci.OutputThoughtsTokens
	}
	fmt.Fprintf(buf, "\nllm guidance (%d check-ins, tokens_in=%d, tokens_out=%d, final_share=%.1f%%):\n",
		len(summary.CheckIns), totalIn, totalOut, summary.FinalGuidedShare*100.0)
	for _, st := range summary.FinalTemplateStats {
		fmt.Fprintf(buf, "  %s: execs=%d new_signal_hits=%d (%s)\n",
			st.ID, st.Execs, st.NewSignalHits, st.Intent)
	}
}
