// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/syz-cluster/pkg/app"
	"github.com/google/syzkaller/syz-cluster/pkg/fuzz"
	"github.com/google/syzkaller/syz-cluster/pkg/triage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShouldEnableGuidance(t *testing.T) {
	enabledCfg := &app.AppConfig{
		AI: &app.AIConfig{
			GeminiAPIKey: "gcp-secret:key",
			FuzzGuidance: true,
		},
	}
	normalSeries := &api.Series{
		ID:      "s1",
		Patches: []api.SeriesPatch{{Seq: 1, Body: []byte("diff --git a/a.c b/a.c\n")}},
	}
	emptySeries := &api.Series{ID: "s-empty"}
	stableRCSeries := &api.Series{
		ID:                "s2",
		XStable:           "review",
		XKernelTestBranch: "linux-6.12.y",
		Patches:           []api.SeriesPatch{{Seq: 1, Body: []byte("diff --git a/a.c b/a.c\n")}},
	}

	assert.True(t, shouldEnableGuidance(enabledCfg, normalSeries, "/workdir/repo"))
	assert.False(t, shouldEnableGuidance(enabledCfg, emptySeries, "/workdir/repo"))
	assert.False(t, shouldEnableGuidance(enabledCfg, normalSeries, ""))
	assert.False(t, shouldEnableGuidance(nil, normalSeries, "/workdir/repo"))
	assert.False(t, shouldEnableGuidance(&app.AppConfig{}, normalSeries, "/workdir/repo"))
	assert.False(t, shouldEnableGuidance(&app.AppConfig{
		AI: &app.AIConfig{FuzzGuidance: true},
	}, normalSeries, "/workdir/repo"))
	assert.False(t, shouldEnableGuidance(&app.AppConfig{
		AI: &app.AIConfig{GeminiAPIKey: "gcp-secret:key", FuzzGuidance: false},
	}, normalSeries, "/workdir/repo"))
	assert.False(t, shouldEnableGuidance(enabledCfg, nil, "/workdir/repo"))
	assert.False(t, shouldEnableGuidance(enabledCfg, stableRCSeries, "/workdir/repo"))
}

func TestClassifyRunStatus(t *testing.T) {
	assert.Equal(t, api.TestPassed, classifyRunStatus(nil, nil))
	assert.Equal(t, api.TestSkipped, classifyRunStatus(fuzz.ErrSkipFuzzing, nil))
	assert.Equal(t, api.TestPassed, classifyRunStatus(
		fmt.Errorf("fuzz done: %w", context.DeadlineExceeded), context.DeadlineExceeded))
	// A wrapped DeadlineExceeded while runCtx is still active must NOT be misclassified as TestPassed.
	assert.Equal(t, api.TestError, classifyRunStatus(
		fmt.Errorf("http timeout: %w", context.DeadlineExceeded), nil))
	assert.Equal(t, api.TestError, classifyRunStatus(errors.New("vm boot failed"), nil))
}

func TestFuzzAIPrepareGuidanceAndReuse(t *testing.T) {
	cfg := &app.AppConfig{
		AI: &app.AIConfig{
			GeminiAPIKey: "gcp-secret:key",
			FuzzGuidance: true,
		},
	}
	series := &api.Series{
		ID:      "s1",
		Patches: []api.SeriesPatch{{Seq: 1, Body: []byte("diff --git a/a.c b/a.c\n")}},
	}
	fuzzCfg := &api.FuzzConfig{BaseTree: "torvalds", BaseCommit: "abc123"}

	var configCalls, clientCalls, repoCalls int
	dummyClient := &triage.AIClient{}
	ai := &fuzzAI{
		repoDir: "/workdir/repo",
		loadConfig: func() (*app.AppConfig, error) {
			configCalls++
			return cfg, nil
		},
		newClient: func(context.Context, *app.AppConfig, debugtracer.DebugTracer) (*triage.AIClient, error) {
			clientCalls++
			return dummyClient, nil
		},
		setupRepo: func(repoDir string, gotCfg *api.FuzzConfig, gotSeries *api.Series,
			_ debugtracer.DebugTracer) error {
			repoCalls++
			assert.Equal(t, "/workdir/repo", repoDir)
			assert.Equal(t, fuzzCfg, gotCfg)
			assert.Equal(t, series, gotSeries)
			return nil
		},
	}

	ctx := context.Background()
	gcfg := ai.prepareGuidance(ctx, fuzzCfg, series, "/workdir", "/workdir/artifacts")
	require.NotNil(t, gcfg)
	assert.Equal(t, filepath.Join("/workdir", "llm-tmp"), gcfg.Workdir)
	assert.Equal(t, filepath.Join("/workdir/artifacts", "llm"), gcfg.ArtifactsDir)
	assert.Equal(t, 1, configCalls)
	assert.Equal(t, 1, clientCalls)
	assert.Equal(t, 1, repoCalls)

	// Post-fuzz finding triage reuses the already initialized client and workspace.
	gotClient, err := ai.ensureClient(ctx)
	require.NoError(t, err)
	assert.Same(t, dummyClient, gotClient)
	require.NoError(t, ai.ensureWorkspace(fuzzCfg, series))
	assert.Equal(t, 1, configCalls)
	assert.Equal(t, 1, clientCalls)
	assert.Equal(t, 1, repoCalls)
}

func TestFuzzAIPrepareGuidanceGracefulFailure(t *testing.T) {
	cfg := &app.AppConfig{
		AI: &app.AIConfig{
			GeminiAPIKey: "gcp-secret:key",
			FuzzGuidance: true,
		},
	}
	series := &api.Series{
		ID:      "s1",
		Patches: []api.SeriesPatch{{Seq: 1, Body: []byte("diff --git a/a.c b/a.c\n")}},
	}
	fuzzCfg := &api.FuzzConfig{}

	t.Run("client init fails", func(t *testing.T) {
		repoCalled := false
		ai := &fuzzAI{
			repoDir:    "/workdir/repo",
			loadConfig: func() (*app.AppConfig, error) { return cfg, nil },
			newClient: func(context.Context, *app.AppConfig, debugtracer.DebugTracer) (*triage.AIClient, error) {
				return nil, errors.New("secret unavailable")
			},
			setupRepo: func(string, *api.FuzzConfig, *api.Series, debugtracer.DebugTracer) error {
				repoCalled = true
				return nil
			},
		}
		assert.Nil(t, ai.prepareGuidance(context.Background(), fuzzCfg, series, "/workdir", "/workdir/artifacts"))
		assert.False(t, repoCalled)
	})

	t.Run("workspace setup fails", func(t *testing.T) {
		ai := &fuzzAI{
			repoDir:    "/workdir/repo",
			loadConfig: func() (*app.AppConfig, error) { return cfg, nil },
			newClient: func(context.Context, *app.AppConfig, debugtracer.DebugTracer) (*triage.AIClient, error) {
				return &triage.AIClient{}, nil
			},
			setupRepo: func(string, *api.FuzzConfig, *api.Series, debugtracer.DebugTracer) error {
				return errors.New("patch failed to apply")
			},
		}
		assert.Nil(t, ai.prepareGuidance(context.Background(), fuzzCfg, series, "/workdir", "/workdir/artifacts"))
		assert.False(t, ai.workspaceReady)
	})
}
