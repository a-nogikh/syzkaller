// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigs(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get wd: %v", err)
	}
	// We are in syz-cluster/pkg/app.
	// We want to find syz-cluster/overlays.
	overlaysDir := filepath.Join(wd, "..", "..", "overlays")

	err = filepath.Walk(overlaysDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, "global-config.yaml") {
			return nil
		}

		t.Run(path, func(t *testing.T) {
			_, err := loadConfig(path)
			require.NoError(t, err)
		})
		return nil
	})

	if err != nil {
		t.Fatalf("filepath.Walk failed: %v", err)
	}
}

func TestOwnEmails(t *testing.T) {
	var nilCfg *EmailConfig
	require.Nil(t, nilCfg.OwnEmails())

	cfg := &EmailConfig{
		Dashapi: &DashapiConfig{
			From: "bot@dashapi.com",
		},
		SMTP: &SMTPConfig{
			From: "bot@smtp.com",
		},
		ExtraOwnEmails: []string{
			"bot@kernel.org",
			"bot@dashapi.com",
		},
	}

	got := cfg.OwnEmails()
	want := []string{"bot@dashapi.com", "bot@kernel.org", "bot@smtp.com"}
	require.Equal(t, want, got)
}

func TestAIConfigFuzzGuidance(t *testing.T) {
	dir := t.TempDir()

	defaultPath := filepath.Join(dir, "default.yaml")
	require.NoError(t, os.WriteFile(defaultPath, []byte(`
URL: https://example.com
aiConfig:
  geminiAPIKey: "gcp-secret:key"
`), 0644))
	cfg, err := loadConfig(defaultPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.AI)
	require.False(t, cfg.AI.FuzzGuidance)

	enabledPath := filepath.Join(dir, "enabled.yaml")
	require.NoError(t, os.WriteFile(enabledPath, []byte(`
URL: https://example.com
aiConfig:
  geminiAPIKey: "gcp-secret:key"
  fuzzGuidance: true
`), 0644))
	cfg, err = loadConfig(enabledPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.AI)
	require.True(t, cfg.AI.FuzzGuidance)

	missingKeyPath := filepath.Join(dir, "missing_key.yaml")
	require.NoError(t, os.WriteFile(missingKeyPath, []byte(`
URL: https://example.com
aiConfig:
  fuzzGuidance: true
`), 0644))
	_, err = loadConfig(missingKeyPath)
	require.Error(t, err)
	require.Contains(t, err.Error(), "fuzzGuidance requires geminiAPIKey")
}
