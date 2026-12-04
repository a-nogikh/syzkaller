// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package diff

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/aflow/ai"
	aflowbackend "github.com/google/syzkaller/pkg/aflow/backend"
	"github.com/google/syzkaller/pkg/aflow/flow/fuzzing"
	"github.com/google/syzkaller/pkg/aflow/syzspec"
	"github.com/google/syzkaller/pkg/aflow/trajectory"
	"github.com/google/syzkaller/pkg/corpus"
	"github.com/google/syzkaller/pkg/cover/backend"
	"github.com/google/syzkaller/pkg/fuzzer"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/manager"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vminfo"
	"github.com/google/syzkaller/prog"
)

const (
	DefaultGuidanceInitialDelay = 5 * time.Minute
	DefaultGuidanceInterval     = 30 * time.Minute
	defaultCheckInTimeout       = 10 * time.Minute
	minRemainingForCheckIn      = 6 * time.Minute
	transientBlockRetryDelay    = 3 * time.Second
	failedInitialRetryDelay     = 5 * time.Minute
	defaultCheckInTokenLimit    = 1_000_000

	maxWindowLines          = 80
	hunkAnnotateMargin      = 15
	maxClosestCorpusProgs   = 3
	maxCorpusProgBytes      = 4 * 1024
	maxPromptPatchDiffBytes = 32 * 1024
	maxPrevReasoningBytes   = 8 * 1024
	maxPrevTemplatesBytes   = 6 * 1024
	maxInlineUncoveredBytes = 8 * 1024
	maxInlineLinesPerWindow = 30
	inlineUncoveredContext  = 2
	maxInlineSourceLineLen  = 160
)

type GuidanceConfig struct {
	Provider     aflowbackend.Provider
	Cache        *aflow.Cache
	Workdir      string
	ArtifactsDir string
	Patches      [][]byte
	InitialDelay time.Duration
	Interval     time.Duration
	TokenLimit   int
	Debug        bool

	// Optional override used in unit tests to stub out live LLM execution.
	RunFlow func(ctx context.Context, args ai.PatchGuidanceArgs, round int) (
		ai.PatchGuidanceResult, []*trajectory.Span, error)
}

type guidanceKernel interface {
	FuzzerObj() *fuzzer.Fuzzer
	ReportGenerator() *manager.ReportGeneratorWrapper
	EnabledSyscalls() map[*prog.Syscall]bool
}

type GuidanceCheckInStats struct {
	Round                int                   `json:"round"`
	Timestamp            time.Time             `json:"timestamp"`
	DurationMs           int64                 `json:"duration_ms"`
	InputTokens          int                   `json:"input_tokens"`
	OutputTokens         int                   `json:"output_tokens"`
	OutputThoughtsTokens int                   `json:"output_thoughts_tokens"`
	LLMCalls             int                   `json:"llm_calls"`
	ToolCalls            int                   `json:"tool_calls"`
	KeepExisting         bool                  `json:"keep_existing"`
	PolicyChanged        bool                  `json:"policy_changed"`
	TemplatesCount       int                   `json:"templates_count"`
	TemplateStatsBefore  []fuzzer.TemplateStat `json:"template_stats_before,omitempty"`
}

type GuidanceSessionSummary struct {
	CheckIns           []GuidanceCheckInStats `json:"check_ins"`
	FinalTemplateStats []fuzzer.TemplateStat  `json:"final_template_stats,omitempty"`
	FinalGuidedShare   float64                `json:"final_guided_share"`
}

type GuidanceDryRunSummary struct {
	Stats          GuidanceCheckInStats   `json:"stats"`
	CoverageReport string                 `json:"coverage_report"`
	Result         ai.PatchGuidanceResult `json:"result"`
	SamplePrograms []string               `json:"sample_programs"`
}

type sourceWindow struct {
	File      string
	FuncName  string
	StartLine int
	EndLine   int
}

type patchLineMapper struct {
	mu              sync.Mutex
	cfg             *mgrconfig.Config
	rg              *backend.Impl
	windows         []sourceWindow
	modifiedFiles   map[string]bool
	linePCs         map[string]map[int][]uint64
	symbolizedFiles map[string]bool
	allPCs          map[uint64]int // covPC -> source line number
}

type mapperFuncBounds struct {
	file     string
	funcName string
	minLine  int
	maxLine  int
	hitsHunk bool
}

func buildPatchLineMapper(cfg *mgrconfig.Config, rgWrapper *manager.ReportGeneratorWrapper,
	patches [][]byte) (*patchLineMapper, error) {
	if len(patches) == 0 || rgWrapper == nil {
		return &patchLineMapper{}, nil
	}
	rg, err := rgWrapper.Get()
	if err != nil {
		return nil, err
	}
	return buildPatchLineMapperFromImpl(cfg, rg.Impl, patches)
}

func buildPatchLineMapperFromImpl(cfg *mgrconfig.Config, rg *backend.Impl,
	patches [][]byte) (*patchLineMapper, error) {
	if len(patches) == 0 || rg == nil {
		return &patchLineMapper{}, nil
	}
	files := affectedFiles(patches)
	if len(files) == 0 {
		return &patchLineMapper{}, nil
	}
	hunkRanges := parsePatchHunkRanges(patches, hunkAnnotateMargin)
	pcsByMod := collectModifiedUnitPCs(cfg, rg, files)

	var frames []*backend.Frame
	var err error
	if len(pcsByMod) > 0 && rg.Symbolize != nil {
		frames, err = rg.Symbolize(pcsByMod)
		if err != nil {
			return nil, fmt.Errorf("symbolizing modified compile units: %w", err)
		}
	}

	mapper := &patchLineMapper{
		cfg:             cfg,
		rg:              rg,
		modifiedFiles:   make(map[string]bool, len(files)),
		linePCs:         make(map[string]map[int][]uint64),
		symbolizedFiles: make(map[string]bool, len(files)),
		allPCs:          make(map[uint64]int),
	}
	for _, f := range files {
		clean := filepath.ToSlash(filepath.Clean(f))
		mapper.modifiedFiles[clean] = true
		mapper.symbolizedFiles[clean] = true
	}
	boundsByKey := indexSymbolizedFrames(cfg, frames, files, hunkRanges, mapper)
	mapper.windows = buildMapperWindows(files, hunkRanges, boundsByKey)
	mapper.populateWindowPCs()
	return mapper, nil
}

func (m *patchLineMapper) populateWindowPCs() {
	m.allPCs = make(map[uint64]int)
	for _, w := range m.windows {
		filePCs := m.linePCs[w.File]
		for ln := w.StartLine; ln <= w.EndLine; ln++ {
			for _, pc := range filePCs[ln] {
				if prev, ok := m.allPCs[pc]; !ok || ln < prev {
					m.allPCs[pc] = ln
				}
			}
		}
	}
}

func collectModifiedUnitPCs(cfg *mgrconfig.Config, rg *backend.Impl,
	files []string) map[*vminfo.KernelModule][]uint64 {
	pcsByMod := make(map[*vminfo.KernelModule][]uint64)
	hasHeader := false
	for _, file := range files {
		matchedUnit := false
		for _, unit := range rg.Units {
			if matchRepoPath(unit.Name, file) || matchRepoPath(unit.Path, file) {
				pcsByMod[unit.Module] = append(pcsByMod[unit.Module], unit.PCs...)
				matchedUnit = true
			}
		}
		if !matchedUnit && filepath.Ext(file) == ".h" {
			hasHeader = true
		}
	}
	if hasHeader && cfg != nil {
		// PatchFocusAreas already records every symbol whose compiled code changed
		// (including callers that inline modified header functions) in symbolsArea.
		collectFocusSymbolPCs(cfg, rg, pcsByMod)
	}
	for mod, pcs := range pcsByMod {
		slices.Sort(pcs)
		pcsByMod[mod] = slices.Compact(pcs)
	}
	return pcsByMod
}

func collectFocusSymbolPCs(cfg *mgrconfig.Config, rg *backend.Impl,
	pcsByMod map[*vminfo.KernelModule][]uint64) {
	var funcRegexps []*regexp.Regexp
	for _, area := range cfg.Experimental.FocusAreas {
		if area.Name != symbolsArea {
			continue
		}
		for _, expr := range area.Filter.Functions {
			if re, err := regexp.Compile(expr); err == nil {
				funcRegexps = append(funcRegexps, re)
			}
		}
	}
	if len(funcRegexps) == 0 {
		return
	}
	for _, sym := range rg.Symbols {
		for _, re := range funcRegexps {
			if re.MatchString(sym.Name) {
				pcsByMod[sym.Module] = append(pcsByMod[sym.Module], sym.PCs...)
				break
			}
		}
	}
}

type lineRange struct {
	start int
	end   int
}

var hunkHeaderRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

func parsePatchHunkRanges(patches [][]byte, margin int) map[string][]lineRange {
	margin = max(0, margin)
	out := make(map[string][]lineRange)
	for _, patch := range patches {
		var curFile string
		sawMinusHeader := false
		oldRem, newRem := 0, 0
		for rawLine := range strings.SplitSeq(string(patch), "\n") {
			line := strings.TrimSuffix(rawLine, "\r")
			if oldRem > 0 || newRem > 0 {
				switch {
				case strings.HasPrefix(line, "+"):
					newRem--
					continue
				case strings.HasPrefix(line, "-"):
					oldRem--
					continue
				case strings.HasPrefix(line, " "), line == "":
					oldRem--
					newRem--
					continue
				case strings.HasPrefix(line, `\`):
					continue
				default:
					oldRem, newRem = 0, 0
				}
			}
			if strings.HasPrefix(line, "--- ") {
				sawMinusHeader = true
				continue
			}
			if sawMinusHeader {
				sawMinusHeader = false
				if rest, ok := strings.CutPrefix(line, "+++ "); ok {
					curFile = ""
					if rest == "/dev/null" {
						continue
					}
					if path, _, _ := strings.Cut(rest, "\t"); strings.HasPrefix(path, "b/") {
						curFile = filepath.ToSlash(filepath.Clean(strings.TrimPrefix(path, "b/")))
					}
					continue
				}
			}
			if curFile == "" {
				continue
			}
			m := hunkHeaderRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			start, err := strconv.Atoi(m[1])
			if err != nil {
				continue
			}
			count := 1
			if m[2] != "" {
				count, err = strconv.Atoi(m[2])
				if err != nil {
					continue
				}
			}
			oldRem, newRem = parseHunkOldCount(line), max(0, count)
			s := max(1, start)
			e := s + max(count-1, 0)
			out[curFile] = append(out[curFile], lineRange{
				start: max(1, s-margin),
				end:   e + margin,
			})
		}
	}
	for file, rs := range out {
		out[file] = mergeLineRanges(rs)
	}
	return out
}

var hunkOldRe = regexp.MustCompile(`^@@ -\d+(?:,(\d+))? \+`)

func parseHunkOldCount(line string) int {
	m := hunkOldRe.FindStringSubmatch(line)
	if m == nil {
		return 0
	}
	if m[1] == "" {
		return 1
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func mergeLineRanges(rs []lineRange) []lineRange {
	if len(rs) <= 1 {
		return rs
	}
	slices.SortFunc(rs, func(a, b lineRange) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(a.end, b.end))
	})
	merged := []lineRange{rs[0]}
	for _, r := range rs[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end+1 {
			last.end = max(last.end, r.end)
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

func indexSymbolizedFrames(cfg *mgrconfig.Config, frames []*backend.Frame, files []string,
	hunkRanges map[string][]lineRange, mapper *patchLineMapper) map[string]*mapperFuncBounds {
	boundsByKey := make(map[string]*mapperFuncBounds)
	for _, f := range frames {
		if f.Range.StartLine <= 0 {
			continue
		}
		matchedFile := matchAnyRepoFile(f.Name, f.Path, files)
		if matchedFile == "" {
			continue
		}
		covPC := f.PC
		if cfg != nil && cfg.SysTarget != nil {
			covPC = backend.NextInstructionPC(cfg.SysTarget, cfg.Type, f.PC)
		}
		if mapper.linePCs[matchedFile] == nil {
			mapper.linePCs[matchedFile] = make(map[int][]uint64)
		}
		lineSlice := mapper.linePCs[matchedFile][f.Range.StartLine]
		if !slices.Contains(lineSlice, covPC) {
			mapper.linePCs[matchedFile][f.Range.StartLine] = append(lineSlice, covPC)
		}
		if f.FuncName == "" {
			continue
		}
		key := matchedFile + "::" + f.FuncName
		fb := boundsByKey[key]
		if fb == nil {
			fb = &mapperFuncBounds{
				file:     matchedFile,
				funcName: f.FuncName,
				minLine:  f.Range.StartLine,
				maxLine:  f.Range.StartLine,
			}
			boundsByKey[key] = fb
		} else {
			fb.minLine = min(fb.minLine, f.Range.StartLine)
			fb.maxLine = max(fb.maxLine, f.Range.StartLine)
		}
		for _, hr := range hunkRanges[matchedFile] {
			if f.Range.StartLine >= hr.start && f.Range.StartLine <= hr.end {
				fb.hitsHunk = true
				break
			}
		}
	}
	return boundsByKey
}

func matchAnyRepoFile(name, path string, files []string) string {
	for _, targetFile := range files {
		if matchRepoPath(name, targetFile) || matchRepoPath(path, targetFile) {
			return targetFile
		}
	}
	return ""
}

func buildMapperWindows(files []string, hunkRanges map[string][]lineRange,
	boundsByKey map[string]*mapperFuncBounds) []sourceWindow {
	var windows []sourceWindow
	for _, key := range slices.Sorted(maps.Keys(boundsByKey)) {
		fb := boundsByKey[key]
		if !fb.hitsHunk {
			continue
		}
		start := max(1, fb.minLine-3)
		end := fb.maxLine + 3
		if end-start+1 <= maxWindowLines {
			windows = append(windows, sourceWindow{
				File:      fb.file,
				FuncName:  fb.funcName,
				StartLine: start,
				EndLine:   end,
			})
			continue
		}
		for _, hr := range hunkRanges[fb.file] {
			if hr.end < fb.minLine || hr.start > fb.maxLine {
				continue
			}
			wStart := max(start, hr.start-8)
			wEnd := min(end, hr.end+8)
			windows = appendChunkedWindows(windows, fb.file, cmp.Or(fb.funcName, "(function)"), wStart, wEnd)
		}
	}
	// Per-hunk fallback so uninstrumented/macro/header hunks in partially instrumented files
	// still appear in the coverage report.
	for _, file := range files {
		for _, hr := range hunkRanges[file] {
			if hunkOverlapsAnyWindow(file, hr, windows) {
				continue
			}
			wStart := max(1, hr.start)
			wEnd := max(wStart, hr.end)
			windows = appendChunkedWindows(windows, file, "(diff hunk)", wStart, wEnd)
		}
	}
	slices.SortFunc(windows, func(a, b sourceWindow) int {
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.StartLine, b.StartLine); c != 0 {
			return c
		}
		if c := cmp.Compare(a.EndLine, b.EndLine); c != 0 {
			return c
		}
		return cmp.Compare(a.FuncName, b.FuncName)
	})
	windows = mergeOverlappingWindows(windows)
	return windows
}

func appendChunkedWindows(windows []sourceWindow, file, funcName string, start, end int) []sourceWindow {
	for cur := start; cur <= end; cur += maxWindowLines {
		chunkEnd := min(end, cur+maxWindowLines-1)
		windows = append(windows, sourceWindow{
			File:      file,
			FuncName:  funcName,
			StartLine: cur,
			EndLine:   chunkEnd,
		})
	}
	return windows
}

func hunkOverlapsAnyWindow(file string, hr lineRange, windows []sourceWindow) bool {
	for _, w := range windows {
		if w.File == file && hr.start <= w.EndLine && hr.end >= w.StartLine {
			return true
		}
	}
	return false
}

func mergeOverlappingWindows(in []sourceWindow) []sourceWindow {
	if len(in) <= 1 {
		return in
	}
	out := []sourceWindow{in[0]}
	for _, w := range in[1:] {
		last := &out[len(out)-1]
		if w.File == last.File && w.StartLine <= last.EndLine+4 &&
			max(last.EndLine, w.EndLine)-last.StartLine+1 <= maxWindowLines {
			last.EndLine = max(last.EndLine, w.EndLine)
			if last.FuncName != w.FuncName && !strings.Contains(last.FuncName, w.FuncName) {
				last.FuncName += ", " + w.FuncName
			}
			continue
		}
		out = append(out, w)
	}
	return out
}

func matchRepoPath(candidate, relFile string) bool {
	if candidate == "" || relFile == "" {
		return false
	}
	c := filepath.ToSlash(filepath.Clean(candidate))
	r := filepath.ToSlash(filepath.Clean(relFile))
	return c == r || strings.HasSuffix(c, "/"+r)
}

// Render emits a per-function coverage summary of all modified functions/hunks
// (sorted uncovered-first) and inlines compact [+]/[!] source snippets around
// uncovered [!] lines so follow-up check-ins can see live coverage progress
// without re-calling read-source on every modified function.
func (m *patchLineMapper) Render(kernelSrc string, coveredPCs map[uint64]struct{}) string {
	if m == nil || len(m.windows) == 0 {
		return "(no DWARF coverage points resolved for modified files)\n"
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	totalLines, coveredLines := 0, 0
	seenLines := make(map[string]map[int]bool)
	for _, w := range m.windows {
		fileLines := m.linePCs[w.File]
		if seenLines[w.File] == nil {
			seenLines[w.File] = make(map[int]bool)
		}
		for ln := w.StartLine; ln <= w.EndLine; ln++ {
			if seenLines[w.File][ln] {
				continue
			}
			pcs := fileLines[ln]
			if len(pcs) == 0 {
				continue
			}
			seenLines[w.File][ln] = true
			totalLines++
			if anyPCCovered(pcs, coveredPCs) {
				coveredLines++
			}
		}
	}
	pct := 0.0
	if totalLines > 0 {
		pct = 100.0 * float64(coveredLines) / float64(totalLines)
	}
	type winSummary struct {
		w         sourceWindow
		covered   int
		total     int
		uncovered int
	}
	summaries := make([]winSummary, 0, len(m.windows))
	for _, w := range m.windows {
		cov, tot := windowLineStats(w, m.linePCs, coveredPCs)
		summaries = append(summaries, winSummary{w: w, covered: cov, total: tot, uncovered: tot - cov})
	}
	slices.SortFunc(summaries, func(a, b winSummary) int {
		if a.uncovered != b.uncovered {
			return cmp.Compare(b.uncovered, a.uncovered)
		}
		if a.total != b.total {
			return cmp.Compare(b.total, a.total)
		}
		if c := cmp.Compare(a.w.File, b.w.File); c != 0 {
			return c
		}
		return cmp.Compare(a.w.StartLine, b.w.StartLine)
	})

	var sb strings.Builder
	fmt.Fprintf(&sb, "Instrumented lines in modified functions/hunks: %d / %d covered (%.1f%%)\n",
		coveredLines, totalLines, pct)
	fileCache := make(map[string][]string)
	inlineBytes := 0
	omittedSnippets := 0
	for _, s := range summaries {
		if s.total == 0 {
			fmt.Fprintf(&sb, "  %s : %s (lines %d..%d) — NO KCOV coverage callbacks "+
				"(uninstrumented, inlined, or compiled out)\n",
				s.w.File, s.w.FuncName, s.w.StartLine, s.w.EndLine)
			continue
		}
		wPct := 100.0 * float64(s.covered) / float64(s.total)
		fmt.Fprintf(&sb, "  %s : %s (lines %d..%d) — %d / %d covered (%.1f%%)\n",
			s.w.File, s.w.FuncName, s.w.StartLine, s.w.EndLine, s.covered, s.total, wPct)
		if s.uncovered == 0 || kernelSrc == "" {
			continue
		}
		if inlineBytes >= maxInlineUncoveredBytes {
			omittedSnippets++
			continue
		}
		snippet := renderUncoveredSnippet(kernelSrc, s.w, m.linePCs[s.w.File], coveredPCs,
			fileCache, maxInlineUncoveredBytes-inlineBytes)
		if snippet != "" {
			sb.WriteString(snippet)
			inlineBytes += len(snippet)
		}
	}
	if omittedSnippets > 0 {
		fmt.Fprintf(&sb, "  ... (%d more uncovered modified function(s) omitted; use read-source to inspect)\n",
			omittedSnippets)
	}
	sb.WriteString("Use read-source (by Function or File+FirstLine) only for wider context or unmodified callers.\n")
	return sb.String()
}

func renderUncoveredSnippet(kernelSrc string, w sourceWindow, filePCs map[int][]uint64,
	coveredPCs map[uint64]struct{}, fileCache map[string][]string, maxBytes int) string {
	lines, ok := loadCachedSourceLines(kernelSrc, w.File, fileCache)
	if !ok || len(lines) == 0 || maxBytes <= 0 {
		return ""
	}
	var ranges []lineRange
	for ln := w.StartLine; ln <= w.EndLine; ln++ {
		pcs := filePCs[ln]
		if len(pcs) > 0 && !anyPCCovered(pcs, coveredPCs) {
			ranges = append(ranges, lineRange{
				start: max(w.StartLine, ln-inlineUncoveredContext),
				end:   min(min(w.EndLine, len(lines)), ln+inlineUncoveredContext),
			})
		}
	}
	if len(ranges) == 0 {
		return ""
	}
	ranges = mergeLineRanges(ranges)

	var sb strings.Builder
	emitted := 0
	for rIdx, r := range ranges {
		if rIdx > 0 {
			if sb.Len()+8 > maxBytes {
				break
			}
			sb.WriteString("    ...\n")
		}
		for ln := r.start; ln <= r.end; ln++ {
			if emitted >= maxInlineLinesPerWindow {
				sb.WriteString("    ... (truncated; use read-source for full function)\n")
				return sb.String()
			}
			marker := "   "
			if pcs := filePCs[ln]; len(pcs) > 0 {
				if anyPCCovered(pcs, coveredPCs) {
					marker = "[+]"
				} else {
					marker = "[!]"
				}
			}
			text := lines[ln-1]
			if len(text) > maxInlineSourceLineLen {
				text = text[:maxInlineSourceLineLen] + "..."
			}
			entry := fmt.Sprintf("    %s %4d | %s\n", marker, ln, text)
			if sb.Len()+len(entry) > maxBytes {
				return sb.String()
			}
			sb.WriteString(entry)
			emitted++
		}
	}
	return sb.String()
}

func loadCachedSourceLines(kernelSrc, relFile string, cache map[string][]string) ([]string, bool) {
	if lines, ok := cache[relFile]; ok {
		return lines, lines != nil
	}
	data, err := os.ReadFile(filepath.Join(kernelSrc, filepath.FromSlash(relFile)))
	if err != nil {
		cache[relFile] = nil
		return nil, false
	}
	raw := strings.Split(string(data), "\n")
	for i := range raw {
		raw[i] = strings.TrimRight(raw[i], "\r")
	}
	cache[relFile] = raw
	return raw, true
}

func windowLineStats(w sourceWindow, linePCs map[string]map[int][]uint64,
	coveredPCs map[uint64]struct{}) (covered, total int) {
	filePCs := linePCs[w.File]
	for ln := w.StartLine; ln <= w.EndLine; ln++ {
		pcs := filePCs[ln]
		if len(pcs) == 0 {
			continue
		}
		total++
		if anyPCCovered(pcs, coveredPCs) {
			covered++
		}
	}
	return covered, total
}

type coverageSnapshot struct {
	mapper     *patchLineMapper
	coveredPCs map[uint64]struct{}
}

func (m *patchLineMapper) NewCoverageSnapshot(coveredPCs map[uint64]struct{}) fuzzing.LineCoverageProvider {
	if m == nil {
		return nil
	}
	return &coverageSnapshot{
		mapper:     m,
		coveredPCs: coveredPCs,
	}
}

func (s *coverageSnapshot) FileLineCoverage(relFile string) (map[int]bool, error) {
	clean := filepath.ToSlash(filepath.Clean(relFile))
	filePCs, err := s.mapper.ensureFileLinePCs(clean)
	if err != nil {
		return nil, err
	}
	out := make(map[int]bool, len(filePCs))
	for ln, pcs := range filePCs {
		if len(pcs) > 0 {
			out[ln] = anyPCCovered(pcs, s.coveredPCs)
		}
	}
	return out, nil
}

func (s *coverageSnapshot) FunctionLocation(funcName string) fuzzing.FunctionLocation {
	return s.mapper.findFunctionLocation(funcName)
}

func (m *patchLineMapper) ensureFileLinePCs(cleanRel string) (map[int][]uint64, error) {
	m.mu.Lock()
	if m.symbolizedFiles[cleanRel] {
		res := m.linePCs[cleanRel]
		m.mu.Unlock()
		return res, nil
	}
	if existing, ok := m.linePCs[cleanRel]; ok && len(existing) > 0 && m.rg == nil {
		m.mu.Unlock()
		return existing, nil
	}
	rg := m.rg
	cfg := m.cfg
	m.mu.Unlock()

	if rg == nil || rg.Symbolize == nil {
		return nil, nil
	}
	pcsByMod := collectModifiedUnitPCs(cfg, rg, []string{cleanRel})
	if len(pcsByMod) == 0 {
		m.mu.Lock()
		if m.symbolizedFiles == nil {
			m.symbolizedFiles = make(map[string]bool)
		}
		m.symbolizedFiles[cleanRel] = true
		m.mu.Unlock()
		return nil, nil
	}
	frames, err := rg.Symbolize(pcsByMod)
	if err != nil {
		return nil, err
	}
	filePCs := make(map[int][]uint64)
	for _, f := range frames {
		if f.Range.StartLine <= 0 || (!matchRepoPath(f.Name, cleanRel) && !matchRepoPath(f.Path, cleanRel)) {
			continue
		}
		covPC := f.PC
		if cfg != nil && cfg.SysTarget != nil {
			covPC = backend.NextInstructionPC(cfg.SysTarget, cfg.Type, f.PC)
		}
		if !slices.Contains(filePCs[f.Range.StartLine], covPC) {
			filePCs[f.Range.StartLine] = append(filePCs[f.Range.StartLine], covPC)
		}
	}
	m.mu.Lock()
	if m.linePCs == nil {
		m.linePCs = make(map[string]map[int][]uint64)
	}
	if m.symbolizedFiles == nil {
		m.symbolizedFiles = make(map[string]bool)
	}
	m.linePCs[cleanRel] = filePCs
	m.symbolizedFiles[cleanRel] = true
	m.mu.Unlock()
	return filePCs, nil
}

func (m *patchLineMapper) findFunctionLocation(funcName string) fuzzing.FunctionLocation {
	if file, start, end, ok := m.findWindowFunction(funcName); ok {
		return fuzzing.FunctionLocation{
			File:      file,
			StartLine: start,
			EndLine:   end,
			Found:     true,
		}
	}
	m.mu.Lock()
	rg := m.rg
	m.mu.Unlock()
	if rg == nil || rg.Symbolize == nil {
		return fuzzing.FunctionLocation{}
	}
	sym := findSymbolByName(rg.Symbols, funcName)
	if sym == nil {
		return fuzzing.FunctionLocation{}
	}
	if len(sym.PCs) == 0 {
		unitFile := ""
		if sym.Unit != nil && sym.Unit.Name != "" {
			unitFile = filepath.ToSlash(filepath.Clean(sym.Unit.Name))
		}
		return fuzzing.FunctionLocation{
			File:           unitFile,
			Found:          true,
			Uninstrumented: true,
		}
	}
	// Clone sym.PCs because dwarf symbolizeModule subtracts mod.Addr in-place for .ko modules,
	// and sym.PCs aliases sym.Unit.PCs.
	frames, err := rg.Symbolize(map[*vminfo.KernelModule][]uint64{sym.Module: slices.Clone(sym.PCs)})
	if err != nil || len(frames) == 0 {
		return fuzzing.FunctionLocation{}
	}
	file, start, end, ok := frameLineBounds(sym, frames)
	return fuzzing.FunctionLocation{
		File:      file,
		StartLine: start,
		EndLine:   end,
		Found:     ok,
	}
}

func (m *patchLineMapper) findWindowFunction(funcName string) (string, int, int, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, w := range m.windows {
		for part := range strings.SplitSeq(w.FuncName, ",") {
			if strings.TrimSpace(part) == funcName {
				return w.File, w.StartLine, w.EndLine, true
			}
		}
	}
	return "", 0, 0, false
}

func findSymbolByName(symbols []*backend.Symbol, funcName string) *backend.Symbol {
	var uninstrumented *backend.Symbol
	for _, sym := range symbols {
		if sym.Name != funcName {
			continue
		}
		if len(sym.PCs) > 0 {
			return sym
		}
		if uninstrumented == nil {
			uninstrumented = sym
		}
	}
	return uninstrumented
}

func frameLineBounds(sym *backend.Symbol, frames []*backend.Frame) (string, int, int, bool) {
	relFile := ""
	// Prefer non-inline frame file names so static functions defined in headers
	// (emitted out-of-line inside a .c compile unit) resolve to the header file.
	for _, f := range frames {
		if f.Range.StartLine > 0 && !f.Inline && f.Name != "" {
			relFile = filepath.ToSlash(filepath.Clean(f.Name))
			break
		}
	}
	if relFile == "" && sym.Unit != nil && sym.Unit.Name != "" {
		relFile = filepath.ToSlash(filepath.Clean(sym.Unit.Name))
	}
	minLine, maxLine := 0, 0
	for _, f := range frames {
		if f.Range.StartLine <= 0 || f.Inline {
			continue
		}
		if relFile != "" && !matchRepoPath(f.Name, relFile) && !matchRepoPath(f.Path, relFile) {
			continue
		}
		if minLine == 0 || f.Range.StartLine < minLine {
			minLine = f.Range.StartLine
		}
		maxLine = max(maxLine, f.Range.StartLine)
	}
	if relFile == "" || minLine == 0 {
		return "", 0, 0, false
	}
	return relFile, max(1, minLine-3), maxLine + 3, true
}

func anyPCCovered(pcs []uint64, covered map[uint64]struct{}) bool {
	for _, pc := range pcs {
		if _, ok := covered[pc]; ok {
			return true
		}
	}
	return false
}

func selectClosestCorpusPrograms(corp *corpus.Corpus, mapper *patchLineMapper) string {
	if corp == nil {
		return "(no corpus programs yet)"
	}
	items := corp.Items()
	if len(items) == 0 {
		return "(corpus is currently empty)"
	}
	seenProgs := make(map[*prog.Prog]bool)
	var scored []scoredCorpusProg
	for _, item := range items {
		if item == nil || item.Prog == nil || seenProgs[item.Prog] {
			continue
		}
		hits := 0
		var hitLines map[int]struct{}
		if mapper != nil && len(mapper.allPCs) > 0 {
			for _, pc := range item.Cover {
				if ln, ok := mapper.allPCs[pc]; ok {
					hits++
					if hitLines == nil {
						hitLines = make(map[int]struct{})
					}
					hitLines[ln] = struct{}{}
				}
			}
		}
		if hits == 0 {
			continue
		}
		seenProgs[item.Prog] = true
		score := len(hitLines)*1000 + hits*10 - len(item.Prog.Calls)*5
		scored = append(scored, scoredCorpusProg{
			prog:      item.Prog,
			sig:       item.Sig,
			score:     score,
			hits:      hits,
			uniqLines: len(hitLines),
		})
	}
	fileFallback := false
	if len(scored) == 0 {
		scored = scoreModifiedFileFallback(items, mapper, seenProgs)
		fileFallback = true
	}
	if len(scored) == 0 {
		return "(no corpus programs have reached the focused patch area yet)"
	}
	slices.SortFunc(scored, func(a, b scoredCorpusProg) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return cmp.Compare(a.sig, b.sig)
	})
	if len(scored) > maxClosestCorpusProgs {
		scored = scored[:maxClosestCorpusProgs]
	}
	blobs := &syzspec.BlobStore{}
	var sb strings.Builder
	for i, sp := range scored {
		if fileFallback {
			fmt.Fprintf(&sb, "# Program %d (%d calls, %d modified-file PCs):\n",
				i+1, len(sp.prog.Calls), sp.hits)
		} else {
			fmt.Fprintf(&sb, "# Program %d (%d calls, %d modified-function PCs across %d lines):\n",
				i+1, len(sp.prog.Calls), sp.hits, sp.uniqLines)
		}
		sb.WriteString(truncateCorpusProg(blobs.ReplaceBlobs(string(sp.prog.Serialize())), maxCorpusProgBytes))
		sb.WriteByte('\n')
	}
	return sb.String()
}

type scoredCorpusProg struct {
	prog      *prog.Prog
	sig       string
	score     int
	hits      int
	uniqLines int
}

func scoreModifiedFileFallback(items []*corpus.Item, mapper *patchLineMapper,
	seenProgs map[*prog.Prog]bool) []scoredCorpusProg {
	if mapper == nil {
		return nil
	}
	filePCs := make(map[uint64]struct{})
	mapper.mu.Lock()
	for file, lines := range mapper.linePCs {
		if len(mapper.modifiedFiles) > 0 && !mapper.modifiedFiles[file] {
			continue
		}
		for _, pcs := range lines {
			for _, pc := range pcs {
				filePCs[pc] = struct{}{}
			}
		}
	}
	mapper.mu.Unlock()
	if len(filePCs) == 0 {
		return nil
	}
	var out []scoredCorpusProg
	for _, item := range items {
		if item == nil || item.Prog == nil || seenProgs[item.Prog] {
			continue
		}
		hits := 0
		for _, pc := range item.Cover {
			if _, ok := filePCs[pc]; ok {
				hits++
			}
		}
		if hits > 0 {
			seenProgs[item.Prog] = true
			out = append(out, scoredCorpusProg{
				prog:  item.Prog,
				sig:   item.Sig,
				score: hits*10 - len(item.Prog.Calls)*5,
				hits:  hits,
			})
		}
	}
	return out
}

func truncateCorpusProg(text string, maxBytes int) string {
	if maxBytes <= 0 || len(text) <= maxBytes {
		return text
	}
	cut := strings.LastIndexByte(text[:maxBytes], '\n')
	if cut <= 0 {
		cut = maxBytes
	}
	return fmt.Sprintf("%s\n# ... (truncated, %d bytes omitted)\n", text[:cut], len(text)-cut)
}

func formatPreviousGuidance(g *prog.PatchGuidance, stats []fuzzer.TemplateStat,
	prevTemplates []ai.PatchGuidanceTemplate, share float64, round int, prevReasoning string) string {
	if round <= 1 {
		return "(initial check-in)"
	}
	if g == nil {
		return fmt.Sprintf("(initial check-in; round #%d — prior check-in did not install active guidance)", round)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Check-in round #%d; current guided attention share: %.1f%%\n", round, share*100.0)
	tmplByID := make(map[string]ai.PatchGuidanceTemplate, len(prevTemplates))
	for i, tmpl := range prevTemplates {
		id := strings.TrimSpace(tmpl.ID)
		if id == "" {
			id = fmt.Sprintf("tmpl-%d", i+1)
		}
		tmplByID[id] = tmpl
	}
	if len(stats) > 0 {
		sb.WriteString("Active templates performance & definitions:\n")
		tmplBytes := 0
		for _, st := range stats {
			header := fmt.Sprintf("- %s (execs=%d, new_signal_hits=%d): %s\n",
				st.ID, st.Execs, st.NewSignalHits, st.Intent)
			sb.WriteString(header)
			tmpl, hasDef := tmplByID[st.ID]
			if !hasDef || tmplBytes >= maxPrevTemplatesBytes {
				fmt.Fprintf(&sb, "  steps=[%s]\n", strings.Join(st.Steps, " -> "))
				continue
			}
			for stepIdx, step := range tmpl.Steps {
				line := formatTemplateStepSummary(stepIdx, step)
				if tmplBytes+len(line) > maxPrevTemplatesBytes {
					sb.WriteString("  ... (remaining step details omitted)\n")
					tmplBytes = maxPrevTemplatesBytes
					break
				}
				sb.WriteString(line)
				tmplBytes += len(line)
			}
		}
	}
	if notes := strings.TrimSpace(prevReasoning); notes != "" {
		if len(notes) > maxPrevReasoningBytes {
			notes = notes[:maxPrevReasoningBytes] + "... (truncated)"
		}
		sb.WriteString("\nPrevious check-in analysis notes (reuse verified findings instead of re-reading files):\n")
		sb.WriteString(notes)
		sb.WriteByte('\n')
	}
	return sb.String()
}

func formatTemplateStepSummary(stepIdx int, step ai.PatchGuidanceStep) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "  [%d] %s", stepIdx, strings.TrimSpace(step.Syscall))
	if step.UseResourceFromStep >= 0 {
		fmt.Fprintf(&sb, " res=%d", step.UseResourceFromStep)
	}
	if step.UseVmaFromStep >= 0 {
		fmt.Fprintf(&sb, " vma=%d", step.UseVmaFromStep)
	}
	if step.Async {
		sb.WriteString(" async")
	}
	if len(step.Fields) > 0 {
		parts := make([]string, 0, len(step.Fields))
		for _, f := range step.Fields {
			parts = append(parts, formatTemplateFieldSummary(f))
		}
		fmt.Fprintf(&sb, " {%s}", strings.Join(parts, ", "))
	}
	sb.WriteByte('\n')
	return sb.String()
}

func formatTemplateFieldSummary(f ai.PatchGuidanceField) string {
	name := strings.TrimSpace(f.Field)
	expr := strings.TrimSpace(f.ConstExpr)
	switch {
	case expr != "" && f.Bitmask:
		return fmt.Sprintf("%s=%s(bitmask)", name, expr)
	case expr != "":
		return fmt.Sprintf("%s=%s", name, expr)
	case f.StrVal != "":
		return fmt.Sprintf("%s=%q", name, f.StrVal)
	default:
		return name
	}
}

func (dc *diffContext) guidanceLoop(ctx context.Context) error {
	gcfg := dc.cfg.Guidance
	if gcfg == nil {
		return nil
	}
	gk, ok := dc.new.(guidanceKernel)
	if !ok {
		log.Logf(0, "llm guidance: patched kernel does not support guidance introspection")
		return nil
	}

	// Step 1: Wait until corpus triage completes (99%) or TriageDeadline expires.
	triageTimedOut := false
	select {
	case <-ctx.Done():
		return nil
	case <-dc.waitCorpusTriage(ctx, corpusTriageToMonitor):
	case <-dc.cfg.TriageDeadline():
		triageTimedOut = true
		log.Logf(0, "llm guidance: proceeding after corpus triage deadline")
	}

	// Step 2: Wait InitialDelay (default 5m) for initial focus fuzzing to settle.
	initialDelay := gcfg.InitialDelay
	if initialDelay <= 0 {
		initialDelay = DefaultGuidanceInitialDelay
	}
	if triageTimedOut {
		log.Logf(0, "llm guidance: waiting %v before check-in #1", initialDelay)
	} else {
		log.Logf(0, "llm guidance: corpus triage done, waiting %v before check-in #1", initialDelay)
	}
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(initialDelay):
	}

	interval := gcfg.Interval
	if interval <= 0 {
		interval = DefaultGuidanceInterval
	}
	hasActiveGuidance := func() bool {
		f := gk.FuzzerObj()
		return f != nil && f.Guidance() != nil
	}
	consecutiveFailures := 0
	computeDelay := func(outcome checkInOutcome) time.Duration {
		switch outcome {
		case checkInOK:
			consecutiveFailures = 0
		case checkInFailed:
			consecutiveFailures++
		case checkInNotReady:
			return min(interval, failedInitialRetryDelay)
		}
		d := nextCheckInDelay(interval, outcome == checkInOK, hasActiveGuidance(), consecutiveFailures)
		if d < interval {
			log.Logf(0, "llm guidance: no active templates yet, scheduling retry in %v", d)
		}
		return d
	}

	delay := computeDelay(dc.runGuidanceCheckIn(ctx, gk, 1))
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for round := 2; ; round++ {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			delay = computeDelay(dc.runGuidanceCheckIn(ctx, gk, round))
			timer.Reset(delay)
		}
	}
}

func nextCheckInDelay(interval time.Duration, succeeded, hasActiveGuidance bool,
	consecutiveFailures int) time.Duration {
	if succeeded || hasActiveGuidance || consecutiveFailures <= 0 || consecutiveFailures > 2 {
		return interval
	}
	return min(interval, failedInitialRetryDelay*time.Duration(consecutiveFailures))
}

func (dc *diffContext) getOrBuildLineMapper(gk guidanceKernel) *patchLineMapper {
	dc.mu.Lock()
	cached := dc.guidanceMapper
	dc.mu.Unlock()
	if cached != nil {
		return cached
	}
	rg := gk.ReportGenerator()
	if rg == nil {
		return nil
	}
	mapper, err := buildPatchLineMapper(dc.new.Config(), rg, dc.cfg.Guidance.Patches)
	if err != nil {
		log.Logf(0, "llm guidance: failed to build DWARF line mapper: %v", err)
		return nil
	}
	dc.mu.Lock()
	dc.guidanceMapper = mapper
	dc.mu.Unlock()
	return mapper
}

func hasVerifiedPatchedOnlyBug(store *manager.DiffFuzzerStore) bool {
	if store == nil {
		return false
	}
	for _, bug := range store.List() {
		if bug.PatchedOnly() || (bug.Base.NotCrashed && bug.Base.Crashes == 0 && bug.Patched.Repro != "") {
			return true
		}
	}
	return false
}

type checkInOutcome int

const (
	checkInOK checkInOutcome = iota
	checkInFailed
	checkInNotReady
)

func (dc *diffContext) runGuidanceCheckIn(ctx context.Context, gk guidanceKernel, round int) checkInOutcome {
	if ctx.Err() != nil {
		return checkInOK
	}
	fuzzerObj := gk.FuzzerObj()
	if fuzzerObj == nil {
		log.Logf(0, "llm guidance: fuzzer is not initialized yet at check-in #%d", round)
		return checkInNotReady
	}
	if hasVerifiedPatchedOnlyBug(dc.store) {
		log.Logf(0, "llm guidance: skipping check-in #%d (patched-only crash already verified)", round)
		return checkInOK
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < minRemainingForCheckIn {
		log.Logf(0, "llm guidance: skipping check-in #%d (only %v remaining before deadline)",
			round, time.Until(dl).Round(time.Second))
		return checkInOK
	}

	mapper := dc.getOrBuildLineMapper(gk)
	newCfg := dc.new.Config()
	enabledMap := gk.EnabledSyscalls()
	enabledNames := enabledSyscallNames(enabledMap)
	coveredSlice := fuzzerObj.Config.Corpus.Cover()
	coveredPCs := make(map[uint64]struct{}, len(coveredSlice))
	for _, pc := range coveredSlice {
		coveredPCs[pc] = struct{}{}
	}
	prevStats, curShare := fuzzerObj.GuidanceStats()
	dc.mu.Lock()
	prevReasoning := dc.lastGuidanceReasoning
	prevTemplates := slices.Clone(dc.lastGuidanceTemplates)
	dc.mu.Unlock()

	args := ai.PatchGuidanceArgs{
		TargetArch:     newCfg.TargetArch,
		KernelSrc:      newCfg.KernelSrc,
		KernelConfig:   readKernelConfig(newCfg.KernelObj),
		PatchDiff:      joinPatches(dc.cfg.Guidance.Patches),
		CoverageReport: mapper.Render(newCfg.KernelSrc, coveredPCs),
		CorpusPrograms: selectClosestCorpusPrograms(fuzzerObj.Config.Corpus, mapper),
		PreviousGuidance: formatPreviousGuidance(
			fuzzerObj.Guidance(), prevStats, prevTemplates, curShare, round, prevReasoning,
		),
		EnabledSyscalls: enabledNames,
	}

	log.Logf(0, "llm guidance: starting check-in #%d", round)
	checkCtx, cancel := context.WithTimeout(ctx, defaultCheckInTimeout)
	defer cancel()
	if mapper != nil {
		checkCtx = fuzzing.WithLineCoverage(checkCtx, mapper.NewCoverageSnapshot(coveredPCs))
	}
	start := time.Now()
	res, spans, err := executePatchGuidanceFlow(checkCtx, dc.cfg.Guidance, args, round)
	if err != nil && isTransientBlockedErr(err) && ctx.Err() == nil && checkCtx.Err() == nil {
		log.Logf(0, "llm guidance: check-in #%d hit transient block (%v), retrying once after %v",
			round, err, transientBlockRetryDelay)
		select {
		case <-checkCtx.Done():
			if ctx.Err() != nil {
				return checkInOK
			}
		case <-time.After(transientBlockRetryDelay):
			res, spans, err = executePatchGuidanceFlow(checkCtx, dc.cfg.Guidance, args, round)
		}
	}
	dur := time.Since(start)
	if err != nil {
		if ctx.Err() != nil {
			return checkInOK
		}
		log.Logf(0, "llm guidance: check-in #%d failed after %v: %v", round, dur.Round(time.Millisecond), err)
		saveCheckInArtifacts(dc.cfg.Guidance, round, args, spans, nil, nil)
		return checkInFailed
	}

	compiled, err := fuzzing.CompilePatchGuidance(newCfg.Target, enabledMap, res)
	if err != nil {
		log.Logf(0, "llm guidance: check-in #%d output failed compilation: %v", round, err)
		saveCheckInArtifacts(dc.cfg.Guidance, round, args, spans, &res, nil)
		return checkInFailed
	}

	policyChanged := false
	var samples []string
	if !res.KeepExisting && compiled != nil {
		policyChanged = fuzzerObj.SetGuidance(compiled)
		samples = instantiateSampleProgramsWithCT(
			newCfg.Target, fuzzerObj.ChoiceTable(), fuzzerObj.Config.Corpus.Programs(), compiled, 5,
		)
		dc.mu.Lock()
		dc.lastGuidanceTemplates = slices.Clone(res.Templates)
		dc.mu.Unlock()
	}
	if strings.TrimSpace(res.Reasoning) != "" {
		dc.mu.Lock()
		dc.lastGuidanceReasoning = strings.TrimSpace(res.Reasoning)
		dc.mu.Unlock()
	}
	checkInStat := summarizeCheckInSpans(round, start, dur, spans, res, policyChanged, prevStats)
	dc.recordCheckInStat(checkInStat)

	log.Logf(0, "llm guidance: check-in #%d finished in %v (templates=%d keep_existing=%v "+
		"policy_changed=%v share=%.0f%% tokens_in=%d tokens_out=%d tools=%d)",
		round, dur.Round(time.Millisecond), len(res.Templates), res.KeepExisting,
		policyChanged, fuzzerObj.GuidedShare()*100.0,
		checkInStat.InputTokens, checkInStat.OutputTokens+checkInStat.OutputThoughtsTokens,
		checkInStat.ToolCalls)
	saveCheckInArtifacts(dc.cfg.Guidance, round, args, spans, &res, samples)
	return checkInOK
}

func (dc *diffContext) recordCheckInStat(st GuidanceCheckInStats) {
	dc.mu.Lock()
	dc.guidanceHistory = append(dc.guidanceHistory, st)
	dc.mu.Unlock()
}

func (dc *diffContext) saveGuidanceSummary() {
	if dc.cfg.Guidance == nil || dc.cfg.Guidance.ArtifactsDir == "" {
		return
	}
	summary := GuidanceSessionSummary{}
	dc.mu.Lock()
	summary.CheckIns = slices.Clone(dc.guidanceHistory)
	dc.mu.Unlock()
	if gk, ok := dc.new.(guidanceKernel); ok {
		if f := gk.FuzzerObj(); f != nil {
			summary.FinalTemplateStats, summary.FinalGuidedShare = f.GuidanceStats()
		}
	}
	if err := osutil.MkdirAll(dc.cfg.Guidance.ArtifactsDir); err != nil {
		log.Logf(0, "llm guidance: failed to create artifacts dir: %v", err)
		return
	}
	path := filepath.Join(dc.cfg.Guidance.ArtifactsDir, "template_stats.json")
	if err := writeArtifactJSON(dc.cfg.Guidance.Workdir, path, summary); err != nil {
		log.Logf(0, "llm guidance: failed to write %s: %v", path, err)
	}
}

// RunGuidanceDryRun executes a single offline WorkflowPatchGuidance check-in against
// newCfg's vmlinux and kernel source tree without booting any VMs, instantiates sample
// guided programs, and writes full diagnostics into gcfg.ArtifactsDir.
func RunGuidanceDryRun(ctx context.Context, newCfg *mgrconfig.Config,
	gcfg *GuidanceConfig) (*GuidanceDryRunSummary, error) {
	if gcfg == nil {
		return nil, fmt.Errorf("GuidanceConfig is nil")
	}
	if newCfg == nil {
		return nil, fmt.Errorf("newCfg is nil")
	}
	var mapper *patchLineMapper
	if newCfg.KernelObj != "" && newCfg.SysTarget != nil {
		modules, err := discoverOfflineModules(newCfg)
		if err != nil {
			return nil, fmt.Errorf("discovering kernel modules: %w", err)
		}
		rgWrapper := manager.ReportGeneratorCache(newCfg)
		rgWrapper.Init(modules)
		mapper, err = buildPatchLineMapper(newCfg, rgWrapper, gcfg.Patches)
		if err != nil {
			return nil, fmt.Errorf("building DWARF line mapper: %w", err)
		}
	}
	enabledMap := configuredEnabledSyscalls(newCfg)
	covReport := mapper.Render(newCfg.KernelSrc, nil)
	args := ai.PatchGuidanceArgs{
		TargetArch:       newCfg.TargetArch,
		KernelSrc:        newCfg.KernelSrc,
		KernelConfig:     readKernelConfig(newCfg.KernelObj),
		PatchDiff:        joinPatches(gcfg.Patches),
		CoverageReport:   covReport,
		CorpusPrograms:   "(dry-run mode: 0 corpus programs executed)",
		PreviousGuidance: "(initial check-in)",
		EnabledSyscalls:  enabledSyscallNames(enabledMap),
	}

	checkCtx, cancel := context.WithTimeout(ctx, defaultCheckInTimeout)
	defer cancel()
	if mapper != nil {
		checkCtx = fuzzing.WithLineCoverage(checkCtx, mapper.NewCoverageSnapshot(nil))
	}
	start := time.Now()
	res, spans, err := executePatchGuidanceFlow(checkCtx, gcfg, args, 1)
	dur := time.Since(start)
	if err != nil {
		saveCheckInArtifacts(gcfg, 1, args, spans, nil, nil)
		return nil, err
	}
	compiled, err := fuzzing.CompilePatchGuidance(newCfg.Target, enabledMap, res)
	if err != nil {
		saveCheckInArtifacts(gcfg, 1, args, spans, &res, nil)
		return nil, err
	}
	samples := instantiateSamplePrograms(newCfg.Target, enabledMap, compiled, 5)
	st := summarizeCheckInSpans(1, start, dur, spans, res, compiled != nil, nil)
	saveCheckInArtifacts(gcfg, 1, args, spans, &res, samples)
	return &GuidanceDryRunSummary{
		Stats:          st,
		CoverageReport: covReport,
		Result:         res,
		SamplePrograms: samples,
	}, nil
}

func discoverOfflineModules(cfg *mgrconfig.Config) ([]*vminfo.KernelModule, error) {
	modules, err := backend.DiscoverModules(cfg.SysTarget, cfg.KernelObj, cfg.ModuleObj)
	if err != nil {
		return nil, err
	}
	// Offline .ko modules have Addr == 0; assign non-overlapping synthetic load addresses
	// so module symbols do not collide at [0, Size) during DWARF parsing.
	const modAlign = 16 << 20
	nextAddr := uint64(0x10000000)
	for _, mod := range modules {
		if mod.Name == "" || mod.Addr != 0 {
			continue
		}
		mod.Addr = nextAddr
		step := ((mod.Size + modAlign - 1) / modAlign) * modAlign
		nextAddr += max(step, uint64(modAlign))
	}
	return modules, nil
}

func executePatchGuidanceFlow(ctx context.Context, gcfg *GuidanceConfig,
	args ai.PatchGuidanceArgs, round int) (ai.PatchGuidanceResult, []*trajectory.Span, error) {
	if gcfg.RunFlow != nil {
		return gcfg.RunFlow(ctx, args, round)
	}
	if gcfg.Provider == nil {
		return ai.PatchGuidanceResult{}, nil, fmt.Errorf("GuidanceConfig.Provider is nil")
	}
	flow := aflow.Flows[string(ai.WorkflowPatchGuidance)]
	if flow == nil {
		return ai.PatchGuidanceResult{}, nil, fmt.Errorf("workflow %q is not registered", ai.WorkflowPatchGuidance)
	}
	baseWorkdir := gcfg.Workdir
	if baseWorkdir == "" {
		tmpWorkdir, err := os.MkdirTemp("", "syz-aflow-work-*")
		if err != nil {
			return ai.PatchGuidanceResult{}, nil, err
		}
		defer os.RemoveAll(tmpWorkdir)
		baseWorkdir = tmpWorkdir
	} else {
		baseWorkdir = filepath.Join(baseWorkdir, fmt.Sprintf("round_%d", round))
		if err := osutil.MkdirAll(baseWorkdir); err != nil {
			return ai.PatchGuidanceResult{}, nil, err
		}
	}

	// LLMAgent.generateContentCached requires a non-nil *aflow.Cache; use an ephemeral
	// directory when caching is disabled so calls never panic and never persist across runs.
	cache := gcfg.Cache
	if cache == nil {
		tmpCacheDir, err := os.MkdirTemp("", "syz-aflow-cache-*")
		if err != nil {
			return ai.PatchGuidanceResult{}, nil, err
		}
		defer os.RemoveAll(tmpCacheDir)
		cache, err = aflow.NewCache(tmpCacheDir, 64<<20)
		if err != nil {
			return ai.PatchGuidanceResult{}, nil, err
		}
	}

	tokenLimit := gcfg.TokenLimit
	if tokenLimit <= 0 {
		tokenLimit = defaultCheckInTokenLimit
	}
	rawInputs, err := toMapViaJSON(args)
	if err != nil {
		return ai.PatchGuidanceResult{}, nil, err
	}
	var mu sync.Mutex
	var spans []*trajectory.Span
	onEvent := func(span *trajectory.Span) error {
		if !span.Finished.IsZero() {
			cp := *span
			mu.Lock()
			spans = append(spans, &cp)
			mu.Unlock()
			switch span.Type {
			case trajectory.SpanLLM:
				log.Logf(0, "llm guidance: round #%d llm %s finished in %v (in=%d out=%d thoughts=%d err=%q)",
					round, span.Name, span.Finished.Sub(span.Started).Round(time.Millisecond),
					span.InputTokens, span.OutputTokens, span.OutputThoughtsTokens, span.Error)
			case trajectory.SpanTool:
				log.Logf(0, "llm guidance: round #%d tool %s finished in %v (err=%q)",
					round, span.Name, span.Finished.Sub(span.Started).Round(time.Millisecond), span.Error)
			}
		}
		return nil
	}
	rawOutputs, err := flow.Execute(ctx, rawInputs, aflow.ExecuteOptions{
		Provider:   gcfg.Provider,
		Workdir:    baseWorkdir,
		Cache:      cache,
		OnEvent:    onEvent,
		Debug:      gcfg.Debug,
		TokenLimit: tokenLimit,
		Logf:       log.Logf,
	})
	slices.SortFunc(spans, func(a, b *trajectory.Span) int {
		return cmp.Compare(a.Seq, b.Seq)
	})
	if err != nil {
		return ai.PatchGuidanceResult{}, spans, err
	}
	var out ai.PatchGuidanceResult
	if err := fromMapViaJSON(rawOutputs, &out); err != nil {
		return ai.PatchGuidanceResult{}, spans, err
	}
	return out, spans, nil
}

func summarizeCheckInSpans(round int, start time.Time, dur time.Duration,
	spans []*trajectory.Span, res ai.PatchGuidanceResult, policyChanged bool,
	prevStats []fuzzer.TemplateStat) GuidanceCheckInStats {
	st := GuidanceCheckInStats{
		Round:               round,
		Timestamp:           start,
		DurationMs:          dur.Milliseconds(),
		KeepExisting:        res.KeepExisting,
		PolicyChanged:       policyChanged,
		TemplatesCount:      len(res.Templates),
		TemplateStatsBefore: prevStats,
	}
	for _, sp := range spans {
		switch sp.Type {
		case trajectory.SpanLLM:
			st.LLMCalls++
			st.InputTokens += sp.InputTokens
			st.OutputTokens += sp.OutputTokens
			st.OutputThoughtsTokens += sp.OutputThoughtsTokens
		case trajectory.SpanTool:
			st.ToolCalls++
		}
	}
	return st
}

func saveCheckInArtifacts(gcfg *GuidanceConfig, round int, args ai.PatchGuidanceArgs,
	spans []*trajectory.Span, res *ai.PatchGuidanceResult, samples []string) {
	if gcfg == nil || gcfg.ArtifactsDir == "" {
		return
	}
	dir := gcfg.ArtifactsDir
	stageDir := gcfg.Workdir
	if err := osutil.MkdirAll(dir); err != nil {
		log.Logf(0, "llm guidance: failed to create %s: %v", dir, err)
		return
	}
	prefix := filepath.Join(dir, fmt.Sprintf("checkin_%d", round))
	promptSummary := fmt.Sprintf(`Target: linux/%s
EnabledSyscalls: %d

=== PATCH DIFF ===
%s

=== COVERAGE REPORT ===
%s

=== CORPUS PROGRAMS ===
%s

=== PREVIOUS GUIDANCE ===
%s
`,
		args.TargetArch, len(args.EnabledSyscalls), args.PatchDiff,
		args.CoverageReport, args.CorpusPrograms, args.PreviousGuidance,
	)
	if err := writeArtifactFile(stageDir, prefix+"_prompt.txt", []byte(promptSummary)); err != nil {
		log.Logf(0, "llm guidance: failed to write prompt artifact: %v", err)
	}
	if len(spans) > 0 {
		if err := writeArtifactJSON(stageDir, prefix+"_trajectory.json", spans); err != nil {
			log.Logf(0, "llm guidance: failed to write trajectory artifact: %v", err)
		}
	}
	if res != nil {
		if err := writeArtifactJSON(stageDir, prefix+"_guidance.json", res); err != nil {
			log.Logf(0, "llm guidance: failed to write guidance artifact: %v", err)
		}
	}
	if len(samples) > 0 {
		if err := writeArtifactFile(stageDir, prefix+"_samples.syz", []byte(strings.Join(samples, "\n---\n"))); err != nil {
			log.Logf(0, "llm guidance: failed to write sample programs: %v", err)
		}
	}
}

func writeArtifactJSON(stageDir, dstPath string, val any) error {
	data, err := json.MarshalIndent(val, "", "  ")
	if err != nil {
		return err
	}
	return writeArtifactFile(stageDir, dstPath, data)
}

// writeArtifactFile stages the file outside ArtifactsDir (in stageDir, on the same volume
// when configured) and atomically renames it into place so concurrent archive uploads
// (e.g. osutil.TarGzDirectory) never observe a partially written file or ephemeral temp file.
func writeArtifactFile(stageDir, dstPath string, data []byte) error {
	if stageDir == "" {
		return os.WriteFile(dstPath, data, 0644)
	}
	if err := osutil.MkdirAll(stageDir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stageDir, ".artifact-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		// Fall back only if stageDir and dstPath are on different filesystems.
		if errors.Is(err, syscall.EXDEV) {
			return os.WriteFile(dstPath, data, 0644)
		}
		return err
	}
	cleanup = false
	return nil
}

func instantiateSamplePrograms(target *prog.Target, enabled map[*prog.Syscall]bool,
	g *prog.PatchGuidance, count int) []string {
	if target == nil || g == nil || len(g.Templates) == 0 {
		return nil
	}
	generatable := false
	for c, ok := range enabled {
		if ok && !c.Attrs.NoGenerate && !c.Attrs.Disabled {
			generatable = true
			break
		}
	}
	if !generatable {
		return nil
	}
	ct := target.BuildChoiceTable(nil, enabled)
	return instantiateSampleProgramsWithCT(target, ct, nil, g, count)
}

func instantiateSampleProgramsWithCT(target *prog.Target, ct *prog.ChoiceTable,
	corpusProgs []*prog.Prog, g *prog.PatchGuidance, count int) []string {
	if target == nil || ct == nil || g == nil || len(g.Templates) == 0 {
		return nil
	}
	// Clone templates when rendering diagnostic samples so sample generation never
	// mutates live Execs counters or races with concurrent fuzzer readers.
	sampleGuidance := &prog.PatchGuidance{}
	for _, t := range g.Templates {
		if t != nil {
			sampleGuidance.Templates = append(sampleGuidance.Templates, &prog.CallTemplate{
				ID:     t.ID,
				Intent: t.Intent,
				Steps:  t.Steps,
			})
		}
	}
	rs := rand.NewSource(1)
	var out []string
	for i := range count {
		p, tmpl := target.GenerateGuided(rs, prog.RecommendedCalls, ct, corpusProgs, sampleGuidance)
		if p == nil || len(p.Calls) == 0 {
			continue
		}
		header := fmt.Sprintf("# Sample %d", i+1)
		if tmpl != nil {
			header = fmt.Sprintf("# Sample %d (template %q: %s)", i+1, tmpl.ID, tmpl.Intent)
		}
		out = append(out, header+"\n"+string(p.Serialize()))
	}
	return out
}

func configuredEnabledSyscalls(cfg *mgrconfig.Config) map[*prog.Syscall]bool {
	out := make(map[*prog.Syscall]bool)
	if cfg == nil || cfg.Target == nil {
		return out
	}
	ids := cfg.Syscalls
	if len(ids) == 0 && (len(cfg.EnabledSyscalls) > 0 || len(cfg.DisabledSyscalls) > 0) {
		if parsed, err := mgrconfig.ParseEnabledSyscalls(
			cfg.Target, cfg.EnabledSyscalls, cfg.DisabledSyscalls, mgrconfig.AnyDescriptions,
		); err == nil {
			ids = parsed
		}
	}
	if len(ids) > 0 {
		for _, id := range ids {
			if id >= 0 && id < len(cfg.Target.Syscalls) {
				c := cfg.Target.Syscalls[id]
				if !c.Attrs.Disabled {
					out[c] = true
				}
			}
		}
		return out
	}
	if len(cfg.EnabledSyscalls) > 0 {
		return out
	}
	for _, c := range cfg.Target.Syscalls {
		if !c.Attrs.Disabled {
			out[c] = true
		}
	}
	return out
}

func enabledSyscallNames(m map[*prog.Syscall]bool) []string {
	names := make([]string, 0, len(m))
	for c := range m {
		if c != nil && !c.Attrs.Disabled {
			names = append(names, c.Name)
		}
	}
	slices.Sort(names)
	return names
}

func isTransientBlockedErr(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[*aflowbackend.BlockedError](err); ok {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "request blocked:") || msg == "SAFETY"
}

func readKernelConfig(kernelObj string) string {
	if kernelObj == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(kernelObj, ".config"),
		filepath.Join(kernelObj, "kernel.config"),
		filepath.Join(filepath.Dir(kernelObj), "kernel.config"),
	}
	var raw []byte
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if err == nil && len(data) > 0 {
			raw = data
			break
		}
	}
	if len(raw) == 0 {
		return ""
	}
	// Compact pure banner comments and blank lines while keeping CONFIG_*= and
	// "# CONFIG_* is not set" entries intact for kernel-config-grep.
	var sb strings.Builder
	sb.Grow(len(raw))
	for line := range strings.Lines(string(raw)) {
		if strings.HasPrefix(line, "CONFIG_") || strings.HasPrefix(line, "# CONFIG_") {
			sb.WriteString(line)
		}
	}
	return sb.String()
}

func joinPatches(patches [][]byte) string {
	var parts []string
	for _, p := range patches {
		if len(p) > 0 {
			parts = append(parts, stripNoisyPatchTrailers(string(p)))
		}
	}
	return capPromptPatchDiff(strings.Join(parts, "\n---\n"), maxPromptPatchDiffBytes)
}

func isNonKernelDiffPath(path string) bool {
	return strings.HasPrefix(path, "Documentation/") ||
		strings.HasPrefix(path, "tools/testing/") ||
		path == "MAINTAINERS"
}

// diffGitPath extracts the b/ path from a "diff --git a/... b/..." header line.
func diffGitPath(line string) string {
	rest, ok := strings.CutPrefix(line, "diff --git ")
	if !ok {
		return ""
	}
	fields := strings.Fields(rest)
	if len(fields) < 2 {
		return ""
	}
	return strings.TrimPrefix(fields[1], "b/")
}

func stripNonKernelDiffHunks(diff string) string {
	var sb strings.Builder
	var skipped []string
	skipping := false
	for line := range strings.Lines(diff) {
		if strings.HasPrefix(line, "diff --git ") {
			path := diffGitPath(line)
			if isNonKernelDiffPath(path) {
				skipping = true
				if !slices.Contains(skipped, path) {
					skipped = append(skipped, path)
				}
				continue
			}
			skipping = false
		} else if skipping && (strings.HasPrefix(line, "From ") || line == "---\n") {
			// New patch header in a multi-patch series: stop skipping so commit messages stay intact.
			skipping = false
		}
		if !skipping {
			sb.WriteString(line)
		}
	}
	if len(skipped) > 0 {
		fmt.Fprintf(&sb, "\n... (omitted non-kernel diffs: %s)\n", strings.Join(skipped, ", "))
	}
	return sb.String()
}

// capPromptPatchDiff bounds inline patch diffs sent in every LLM turn so huge
// multi-file series do not exhaust the check-in token budget.
func capPromptPatchDiff(diff string, maxBytes int) string {
	if maxBytes <= 0 || len(diff) <= maxBytes {
		return diff
	}
	diff = stripNonKernelDiffHunks(diff)
	if len(diff) <= maxBytes {
		return diff
	}
	cut := strings.LastIndexByte(diff[:maxBytes], '\n')
	if cut <= 0 {
		cut = maxBytes
	}
	var remainingFiles []string
	for line := range strings.Lines(diff[cut:]) {
		if path := diffGitPath(line); path != "" && !slices.Contains(remainingFiles, path) {
			remainingFiles = append(remainingFiles, path)
		}
	}
	var sb strings.Builder
	sb.WriteString(diff[:cut])
	fmt.Fprintf(&sb,
		"\n\n... (patch diff truncated: %d bytes omitted; use read-source / grep-files to inspect remaining files)",
		len(diff)-cut)
	if len(remainingFiles) > 0 {
		fmt.Fprintf(&sb, "\nRemaining modified files in omitted diff: %s", strings.Join(remainingFiles, ", "))
	}
	sb.WriteByte('\n')
	return sb.String()
}

// stripNoisyPatchTrailers removes long Cc: lists from commit headers before diff --git
// to avoid spending thousands of prompt tokens on mailing list trailers.
func stripNoisyPatchTrailers(patch string) string {
	var sb strings.Builder
	inDiff := false
	for line := range strings.Lines(patch) {
		if strings.HasPrefix(line, "diff --git ") {
			inDiff = true
		}
		if !inDiff && strings.HasPrefix(line, "Cc: ") {
			continue
		}
		sb.WriteString(line)
	}
	return sb.String()
}

func toMapViaJSON(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func fromMapViaJSON(m map[string]any, dst any) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}
