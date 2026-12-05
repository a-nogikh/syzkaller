// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/syzkaller/pkg/build"
	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/manager"
	"github.com/google/syzkaller/pkg/manager/diff"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/pkg/repro"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/syz-cluster/pkg/app"
	clusterbuild "github.com/google/syzkaller/syz-cluster/pkg/build"
	"github.com/google/syzkaller/syz-cluster/pkg/fuzz"
	"github.com/google/syzkaller/syz-cluster/pkg/fuzzconfig"
	"github.com/google/syzkaller/syz-cluster/pkg/triage"
	"github.com/google/syzkaller/syz-cluster/pkg/workspace"
	"golang.org/x/sync/errgroup"
)

var (
	flagConfig       = flag.String("config", "", "path to the fuzz config")
	flagSession      = flag.String("session", "", "session ID")
	flagBaseBuild    = flag.String("base_build", "", "base build ID")
	flagPatchedBuild = flag.String("patched_build", "", "patched build ID")
	flagTime         = flag.String("time", "1h", "how long to fuzz")
	flagWorkdir      = flag.String("workdir", "/workdir", "base workdir path")
	flagTestName     = flag.String("test_name", "", "test name")
	flagRepository   = flag.String("repository", "", "path to a kernel checkout")
)

func main() {
	flag.Parse()
	if *flagConfig == "" || *flagSession == "" || *flagTime == "" || *flagTestName == "" {
		app.Fatalf("--config, --session, --time and --test_name must be set")
	}
	client := app.DefaultClient()
	d, err := time.ParseDuration(*flagTime)
	if err != nil {
		app.Fatalf("invalid --time: %v", err)
	}
	if !prog.GitRevisionKnown() {
		log.Fatalf("the binary is built without the git revision information")
	}

	config := readFuzzConfig()
	ctx := context.Background()
	if err := reportStatus(ctx, config, client, api.TestRunning, nil); err != nil {
		app.Fatalf("failed to report the test: %v", err)
	}

	artifactsDir := filepath.Join(*flagWorkdir, "artifacts")
	osutil.MkdirAll(artifactsDir)
	store := &manager.DiffFuzzerStore{BasePath: artifactsDir}

	// Until there's a way to pass the log.Logger object and capture all,
	// use the global log collection.
	const MB = 1000000
	log.EnableLogCaching(100000, 10*MB)

	ai := newFuzzAI(*flagRepository)
	defer ai.Close()

	var status string
	series, err := client.GetSessionSeries(ctx, *flagSession)
	if err != nil {
		app.Errorf("the step failed: failed to query the series info: %v", err)
		status = api.TestError
	} else {
		baseSymbols, patchedSymbols := readKernelSymbolHashes()
		if fuzz.ShouldSkipFuzzing(baseSymbols, patchedSymbols) {
			status = api.TestSkipped
		} else {
			// Use the outer ctx for AIClient creation so the shared client remains usable for
			// post-fuzz finding triage after the fuzzing timeout expires.
			guidance := ai.prepareGuidance(ctx, config, series, *flagWorkdir, store.BasePath)
			// We want to only cancel the run() operation in order to be able to also report
			// the final test result back.
			runCtx, cancel := context.WithTimeout(ctx, d)
			defer cancel()
			runErr := run(runCtx, fuzzRunParams{
				config:         config,
				client:         client,
				series:         series,
				baseSymbols:    baseSymbols,
				patchedSymbols: patchedSymbols,
				timeout:        d,
				store:          store,
				guidance:       guidance,
			})
			status = classifyRunStatus(runErr, runCtx.Err())
			if status == api.TestError {
				app.Errorf("the step failed: %v", runErr)
			}
		}
	}
	log.Logf(0, "fuzzing is finished")
	logFinalState(store)
	if series != nil && status != api.TestSkipped {
		triageUnreproducedFindings(ctx, config, client, series, store, ai)
	}
	if err := reportStatus(ctx, config, client, status, store); err != nil {
		app.Fatalf("failed to update the test: %v", err)
	}
}

func classifyRunStatus(err, runCtxErr error) string {
	if errors.Is(err, fuzz.ErrSkipFuzzing) {
		return api.TestSkipped
	}
	if err == nil || (errors.Is(err, context.DeadlineExceeded) && errors.Is(runCtxErr, context.DeadlineExceeded)) {
		return api.TestPassed // TODO: what about TestFailed?
	}
	return api.TestError
}

func readKernelSymbolHashes() (build.SectionHashes, build.SectionHashes) {
	// These are saved by the build step.
	baseSymbols, err := clusterbuild.ReadSymbolHashes("/base")
	if err != nil {
		log.Errorf("failed to read base symbol hashes: %v", err)
	}
	patchedSymbols, err := clusterbuild.ReadSymbolHashes("/patched")
	if err != nil {
		log.Errorf("failed to read patched symbol hashes: %v", err)
	}
	log.Logf(0, "extracted %d text symbol hashes for base and %d for patched",
		len(baseSymbols.Text), len(patchedSymbols.Text))
	return baseSymbols, patchedSymbols
}

func readFuzzConfig() *api.FuzzConfig {
	raw, err := os.ReadFile(*flagConfig)
	if err != nil {
		app.Fatalf("failed to read config: %v", err)
		return nil
	}
	var req api.FuzzConfig
	err = json.Unmarshal(raw, &req)
	if err != nil {
		app.Fatalf("failed to unmarshal request: %v, %s", err, raw)
		return nil
	}
	return &req
}

func logFinalState(store *manager.DiffFuzzerStore) {
	log.Logf(0, "status at the end:\n%s", store.PlainTextDump())

	// There can be findings that we did not report only because we failed
	// to come up with a reproducer.
	// Let's log such cases so that it's easier to find and manually review them.
	const countCutOff = 10
	for _, bug := range store.List() {
		if bug.Base.Crashes == 0 && bug.Patched.Crashes >= countCutOff {
			log.Logf(0, "possibly patched-only: %s", bug.Title)
		}
	}
}

type fuzzRunParams struct {
	config         *api.FuzzConfig
	client         *api.Client
	series         *api.Series
	baseSymbols    build.SectionHashes
	patchedSymbols build.SectionHashes
	timeout        time.Duration
	store          *manager.DiffFuzzerStore
	guidance       *diff.GuidanceConfig
}

func run(ctx context.Context, p fuzzRunParams) error {
	base, err := fuzzconfig.GenerateBase(p.config)
	if err != nil {
		return fmt.Errorf("failed to prepare base config: %w", err)
	}
	base.Workdir = filepath.Join(*flagWorkdir, "base")
	patched, err := fuzzconfig.GeneratePatched(p.config)
	if err != nil {
		return fmt.Errorf("failed to prepare patched config: %w", err)
	}
	patched.Workdir = filepath.Join(*flagWorkdir, "patched")
	if *flagRepository != "" {
		base.KernelSrc = *flagRepository
		patched.KernelSrc = *flagRepository
	}

	eg, groupCtx := errgroup.WithContext(ctx)
	statusCtx, stopStatus := context.WithCancel(groupCtx)
	eg.Go(func() error {
		defer stopStatus()
		return fuzz.Run(groupCtx, &fuzz.Params{
			Base:           base,
			Patched:        patched,
			BaseSymbols:    p.baseSymbols,
			PatchedSymbols: p.patchedSymbols,
			Config:         p.config,
			Series:         p.series,
			Timeout:        p.timeout,
			Store:          p.store,
			Guidance:       p.guidance,
			OnBaseCrash: func(ctx context.Context, title string) {
				err := p.client.UploadBaseFinding(ctx, &api.BaseFindingInfo{
					BuildID: *flagBaseBuild,
					Title:   title,
				})
				if err != nil {
					app.Errorf("failed to report a base kernel crash %q: %v", title, err)
				}
			},
			OnBug: func(ctx context.Context, bug *diff.Bug) {
				err := reportFinding(ctx, p.client, bug.Report, bug.Repro, nil)
				if err != nil {
					app.Errorf("failed to report a finding %q: %v", bug.Report.Title, err)
				}
			},
			ShouldIgnoreCrash: func(ctx context.Context, title string) (bool, error) {
				ret, err := p.client.BaseFindingStatus(ctx, &api.BaseFindingInfo{
					BuildID: *flagBaseBuild,
					Title:   title,
				})
				if err != nil {
					return false, err
				}
				if ret.Observed {
					log.Logf(1, "crash %q is already known", title)
				}
				return ret.Observed, nil
			},
		})
	})
	const (
		updatePeriod         = 5 * time.Minute
		artifactUploadPeriod = 30 * time.Minute
	)
	lastArtifactUpdate := time.Now()
	eg.Go(func() error {
		defer log.Logf(0, "status reporting terminated")
		for {
			select {
			case <-statusCtx.Done():
				return nil
			case <-time.After(updatePeriod):
			}
			var useStore *manager.DiffFuzzerStore
			if time.Since(lastArtifactUpdate) > artifactUploadPeriod {
				lastArtifactUpdate = time.Now()
				useStore = p.store
			}
			err := reportStatus(statusCtx, p.config, p.client, api.TestRunning, useStore)
			if err != nil {
				app.Errorf("failed to update status: %v", err)
			}
		}
	})
	return eg.Wait()
}

func reportStatus(ctx context.Context, config *api.FuzzConfig, client *api.Client,
	status string, store *manager.DiffFuzzerStore) error {
	testResult := &api.SessionTest{
		SessionID:      *flagSession,
		TestName:       *flagTestName,
		BaseBuildID:    *flagBaseBuild,
		PatchedBuildID: *flagPatchedBuild,
		Result:         status,
		Log:            []byte(log.CachedLogOutput()),
	}
	err := client.UploadSessionTest(ctx, testResult)
	if err != nil {
		return fmt.Errorf("failed to upload the status: %w", err)
	}
	if store == nil {
		return nil
	}
	tarGzReader, err := compressArtifacts(store.BasePath)
	if errors.Is(err, errWriteOverLimit) {
		app.Errorf("the artifacts archive is too big to upload")
	} else if err != nil {
		return fmt.Errorf("failed to compress the artifacts dir: %w", err)
	} else {
		err = client.UploadTestArtifacts(ctx, *flagSession, *flagTestName, tarGzReader)
		if err != nil {
			return fmt.Errorf("failed to upload the status: %w", err)
		}
	}
	return nil
}

func reportFinding(ctx context.Context, client *api.Client,
	crashReport *report.Report, reproResult *repro.Result,
	aiResult *triage.AIFindingTriageResult) error {
	finding := &api.RawFinding{
		SessionID: *flagSession,
		TestName:  *flagTestName,
		Title:     crashReport.Title,
		Report:    crashReport.Report,
		Log:       crashReport.Output,
	}
	if reproResult != nil {
		if reproResult.Prog != nil {
			finding.SyzRepro = reproResult.Prog.Serialize()
			finding.SyzReproOpts = reproResult.Opts.Serialize()
		}
		if reproResult.CRepro {
			var err error
			finding.CRepro, err = reproResult.CProgram()
			if err != nil {
				app.Errorf("failed to generate C program: %v", err)
			}
		}
	}
	if aiResult != nil {
		finding.ConfirmedByAI = aiResult.Introduced
		finding.TriageTrajectory = aiResult.Trajectory
	}
	return client.UploadFinding(ctx, finding)
}

func compressArtifacts(dir string) (io.Reader, error) {
	var buf bytes.Buffer
	lw := &LimitedWriter{
		writer: &buf,
		// Don't create an archive larger than 128MB.
		limit: 128 * 1000 * 1000,
	}
	err := osutil.TarGzDirectory(dir, lw)
	if err != nil {
		return nil, err
	}
	return &buf, nil
}

type LimitedWriter struct {
	written int
	limit   int
	writer  io.Writer
}

var errWriteOverLimit = errors.New("the writer exceeded the limit")

func (lw *LimitedWriter) Write(p []byte) (n int, err error) {
	if len(p)+lw.written > lw.limit {
		return 0, errWriteOverLimit
	}
	n, err = lw.writer.Write(p)
	lw.written += n
	return
}

// fuzzAI manages lazy, shared initialization of the AI client and patched kernel
// checkout across both live LLM patch guidance and post-fuzz finding triage.
type fuzzAI struct {
	repoDir        string
	appConfig      *app.AppConfig
	configLoaded   bool
	client         *triage.AIClient
	workspaceReady bool

	loadConfig func() (*app.AppConfig, error)
	newClient  func(context.Context, *app.AppConfig, debugtracer.DebugTracer) (*triage.AIClient, error)
	setupRepo  func(string, *api.FuzzConfig, *api.Series, debugtracer.DebugTracer) error
}

func newFuzzAI(repoDir string) *fuzzAI {
	return &fuzzAI{
		repoDir:    repoDir,
		loadConfig: app.Config,
		newClient:  triage.NewAIClient,
		setupRepo:  setupTriageWorkspace,
	}
}

func (f *fuzzAI) Close() {
	if f.client != nil {
		f.client.Close()
		f.client = nil
	}
}

func (f *fuzzAI) config() *app.AppConfig {
	if !f.configLoaded {
		f.configLoaded = true
		cfg, err := f.loadConfig()
		if err != nil {
			log.Logf(0, "failed to load app config for AI features: %v", err)
			return nil
		}
		f.appConfig = cfg
	}
	return f.appConfig
}

func (f *fuzzAI) ensureClient(ctx context.Context) (*triage.AIClient, error) {
	if f.client != nil {
		return f.client, nil
	}
	tracer := &debugtracer.GenericTracer{TraceWriter: log.VerboseWriter(0)}
	client, err := f.newClient(ctx, f.config(), tracer)
	if err != nil {
		return nil, err
	}
	f.client = client
	return f.client, nil
}

func (f *fuzzAI) ensureWorkspace(config *api.FuzzConfig, series *api.Series) error {
	if f.workspaceReady {
		return nil
	}
	tracer := &debugtracer.GenericTracer{TraceWriter: log.VerboseWriter(0)}
	if err := f.setupRepo(f.repoDir, config, series, tracer); err != nil {
		return err
	}
	f.workspaceReady = true
	return nil
}

func shouldEnableGuidance(appCfg *app.AppConfig, series *api.Series, repoDir string) bool {
	return repoDir != "" &&
		appCfg != nil && !appCfg.AI.Empty() && appCfg.AI.FuzzGuidance &&
		series != nil && len(series.Patches) > 0 && !series.IsStableRC()
}

func (f *fuzzAI) prepareGuidance(ctx context.Context, config *api.FuzzConfig, series *api.Series,
	workdir, artifactsDir string) *diff.GuidanceConfig {
	if !shouldEnableGuidance(f.config(), series, f.repoDir) {
		return nil
	}
	aiClient, err := f.ensureClient(ctx)
	if err != nil {
		log.Logf(0, "failed to initialize AI client for fuzz guidance: %v", err)
		return nil
	}
	if err := f.ensureWorkspace(config, series); err != nil {
		log.Logf(0, "failed to prepare workspace for fuzz guidance: %v", err)
		return nil
	}
	return &diff.GuidanceConfig{
		Provider:     aiClient.Provider(),
		Workdir:      filepath.Join(workdir, "llm-tmp"),
		ArtifactsDir: filepath.Join(artifactsDir, "llm"),
	}
}

func triageUnreproducedFindings(ctx context.Context, config *api.FuzzConfig, client *api.Client,
	series *api.Series, store *manager.DiffFuzzerStore, ai *fuzzAI) {
	if ai.repoDir == "" {
		return
	}
	appConfig := ai.config()
	if appConfig == nil || appConfig.AI.Empty() {
		return
	}

	candidates := fuzz.FilterFindingCandidates(store.List())
	if len(candidates) == 0 {
		return
	}

	if series.IsStableRC() {
		log.Logf(0, "skipping AI finding triage for stable RC series")
		return
	}

	aiClient, err := ai.ensureClient(ctx)
	if err != nil {
		log.Logf(0, "failed to initialize AI client for finding triage: %v", err)
		return
	}

	if err := ai.ensureWorkspace(config, series); err != nil {
		log.Logf(0, "failed to prepare workspace for AI triage: %v", err)
		return
	}

	reporter := &unreproducedReporter{
		client:   client,
		aiClient: aiClient,
		store:    store,
		series:   series,
		repoDir:  ai.repoDir,
	}

	for _, bug := range candidates {
		if err := reporter.processFinding(ctx, bug); err != nil {
			log.Logf(0, "failed to process unreproduced finding %q: %v", bug.Title, err)
		}
	}
}

func setupTriageWorkspace(repoDir string, config *api.FuzzConfig, series *api.Series,
	tracer debugtracer.DebugTracer) error {
	ws, err := workspace.New(repoDir, tracer)
	if err != nil {
		return fmt.Errorf("failed to initialize workspace: %w", err)
	}

	if _, err := ws.Checkout(config.BaseTree, config.BaseCommit, series.PatchBodies()); err != nil {
		resetDirtyRepo(repoDir)
		return fmt.Errorf("failed to checkout and apply patches: %w", err)
	}
	if err := ws.CommitPatches(); err != nil {
		resetDirtyRepo(repoDir)
		return fmt.Errorf("failed to commit patches: %w", err)
	}
	return nil
}

func resetDirtyRepo(repoDir string) {
	if _, err := osutil.RunCmd(time.Minute, repoDir, "git", "reset", "--hard", "HEAD"); err != nil {
		log.Logf(0, "failed to reset repo %s: %v", repoDir, err)
	}
	if _, err := osutil.RunCmd(time.Minute, repoDir, "git", "clean", "-fdx"); err != nil {
		log.Logf(0, "failed to clean repo %s: %v", repoDir, err)
	}
}

type unreproducedReporter struct {
	client   *api.Client
	aiClient *triage.AIClient
	store    *manager.DiffFuzzerStore
	series   *api.Series
	repoDir  string
}

func (r *unreproducedReporter) processFinding(ctx context.Context, bug manager.DiffBug) error {
	reportBytes, err := os.ReadFile(filepath.Join(r.store.BasePath, bug.Patched.Report))
	if err != nil {
		return fmt.Errorf("failed to read report: %w", err)
	}

	log.Logf(0, "evaluating unreproduced finding %q with AI", bug.Title)
	aiResult, err := r.aiClient.EvaluateFinding(
		ctx, r.series, string(reportBytes), r.repoDir,
	)
	if aiResult != nil && len(aiResult.Trajectory) > 0 {
		r.store.SaveFile(bug.Title, "triage.html", aiResult.Trajectory)
	}
	if err != nil {
		return fmt.Errorf("AI evaluation failed: %w", err)
	}

	var logBytes []byte
	if bug.Patched.CrashLog != "" {
		var readErr error
		logBytes, readErr = os.ReadFile(filepath.Join(r.store.BasePath, bug.Patched.CrashLog))
		if readErr != nil {
			return fmt.Errorf("failed to read crash log: %w", readErr)
		}
	}

	if aiResult.Introduced {
		log.Logf(0, "AI confirmed unreproduced finding %q was introduced by patch series (reason: %s)",
			bug.Title, aiResult.Reasoning)
		err := reportFinding(ctx, r.client, &report.Report{
			Title:  bug.Title,
			Report: reportBytes,
			Output: logBytes,
		}, nil, aiResult)
		if err != nil {
			return fmt.Errorf("failed to upload AI-confirmed finding: %w", err)
		}
	} else {
		log.Logf(0, "AI rejected unreproduced finding %q (reason: %s)", bug.Title, aiResult.Reasoning)
		if *flagBaseBuild != "" {
			if bErr := r.client.UploadBaseFinding(ctx, &api.BaseFindingInfo{
				BuildID: *flagBaseBuild,
				Title:   bug.Title,
			}); bErr != nil {
				return fmt.Errorf("failed to upload base finding: %w", bErr)
			}
		}
	}
	return nil
}
