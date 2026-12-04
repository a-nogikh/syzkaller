// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package fuzzing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
)

const (
	maxGrepOutputLines  = 100
	maxGrepOutputBytes  = 8 * 1024
	maxGrepLineLen      = 200
	maxGrepFileBytes    = 4 << 20
	maxReadSourceLines  = 120
	defaultReadSrcLines = 80
)

// FunctionLocation describes the resolved source range and KCOV instrumentation
// status of a kernel symbol.
type FunctionLocation struct {
	File           string
	StartLine      int
	EndLine        int
	Found          bool
	Uninstrumented bool
}

// LineCoverageProvider supplies live per-line KCOV coverage annotations for any
// kernel source file or function (modified or unmodified callers) on demand.
type LineCoverageProvider interface {
	FileLineCoverage(relFile string) (map[int]bool, error)
	FunctionLocation(funcName string) FunctionLocation
}

type lineCoverageCtxKey struct{}

// WithLineCoverage attaches a live LineCoverageProvider to ctx so read-source
// annotates returned kernel source lines with [+] (covered) and [!] (uncovered).
func WithLineCoverage(ctx context.Context, p LineCoverageProvider) context.Context {
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, lineCoverageCtxKey{}, p)
}

func lineCoverageFromContext(ctx *aflow.Context) LineCoverageProvider {
	if ctx == nil || ctx.Context == nil {
		return nil
	}
	p, _ := ctx.Context.Value(lineCoverageCtxKey{}).(LineCoverageProvider)
	return p
}

type srcToolState struct {
	KernelSrc string
}

type grepFilesArgs struct {
	Expression   string   `jsonschema:"Regular expression (RE2 syntax) to search in kernel source files."`
	PathPrefixes []string `jsonschema:"Optional relative files or dirs to narrow scope." json:",omitempty"`
}

type grepFilesResult struct {
	Output string `jsonschema:"Matching lines with 1 line of surrounding context, or 'no matches'."`
}

var toolGrepFiles = aflow.NewFuncTool("grep-files", grepKernelFiles, `
Searches Linux kernel source files by regular expression (RE2 syntax) directly on disk with 1 line of context.
Batch multiple identifiers using regex alternation (e.g. 'can_vma_merge_before|anon_vma_compatible') and pass
PathPrefixes (e.g. ['mm/', 'include/linux/']) to keep searches fast and focused.
Do NOT use this tool to search syzkaller syscalls; use search-enabled-syscalls and describe-enabled-syscall instead.
`)

type readSourceArgs struct {
	File      string `jsonschema:"Relative kernel file path (optional if Function is set)." json:",omitempty"`
	FirstLine int    `jsonschema:"1-based starting line number (used when reading by File)." json:",omitempty"`
	LineCount int    `jsonschema:"Number of lines to return (capped at 120, default 80)." json:",omitempty"`
	Function  string `jsonschema:"Exact kernel function name to read with [+]/[!] coverage." json:",omitempty"`
}

type readSourceResult struct {
	Location string `jsonschema:"Resolved file path, line range, and covered/total instrumented line summary."`
	Contents string `jsonschema:"Numbered source lines annotated with [+] (covered) and [!] (uncovered)."`
}

var toolReadSource = aflow.NewFuncTool("read-source", readKernelSource, `
Reads up to 120 lines of ANY Linux kernel source file (modified OR unmodified callers/entrypoints) and
automatically annotates every instrumented line with live fuzzer coverage:
  [+] = already covered in the live corpus
  [!] = instrumented but NOT yet covered (look at the branch condition right above [!]!)
Pass EITHER Function (e.g. 'move_pages_huge_pmd' or an unmodified caller like 'move_pages') OR
File + FirstLine + LineCount. When a modified function shows 0% coverage in the summary, follow its
callers upward with grep-files + read-source to locate the exact [+] -> [!] branch blocking the fuzzer!
`)

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func resolveKernelPath(root, rel string) (string, error) {
	if root == "" {
		return "", fmt.Errorf("KernelSrc is empty")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	cleanRel := filepath.Clean(filepath.FromSlash(strings.TrimSpace(rel)))
	if cleanRel == "." || cleanRel == "" {
		return absRoot, nil
	}
	if filepath.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", aflow.BadCallError("path %q must be relative to the kernel source root", rel)
	}
	joined := filepath.Join(absRoot, cleanRel)
	relCheck, err := filepath.Rel(absRoot, joined)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", aflow.BadCallError("path %q escapes kernel source root", rel)
	}
	return joined, nil
}

func isSearchableSourceFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".o", ".a", ".ko", ".so", ".bin", ".png", ".jpg", ".jpeg", ".gif", ".svg",
		".pdf", ".gz", ".xz", ".bz2", ".zst", ".tar", ".zip", ".pyc", ".class",
		".cmd", ".d", ".mod", ".symvers", ".order":
		return false
	}
	return true
}

func grepKernelFiles(ctx *aflow.Context, state srcToolState, args grepFilesArgs) (grepFilesResult, error) {
	expr := strings.TrimSpace(args.Expression)
	if expr == "" {
		return grepFilesResult{}, aflow.BadCallError("Expression must not be empty")
	}
	// Enable multiline mode so ^ and $ match line boundaries during whole-file pre-filtering.
	re, err := regexp.Compile("(?m:" + expr + ")")
	if err != nil {
		return grepFilesResult{}, aflow.BadCallError("invalid regexp %q: %v", expr, err)
	}
	roots, err := collectGrepRoots(state.KernelSrc, args.PathPrefixes)
	if err != nil {
		return grepFilesResult{}, err
	}

	absRoot, err := filepath.Abs(state.KernelSrc)
	if err != nil {
		return grepFilesResult{}, err
	}
	if res, ok, err := tryGitGrep(absRoot, expr, roots); ok {
		return res, err
	}
	var outLines []string
	matchesPerFile := make(map[string]int)
	truncated := false

	for _, target := range roots {
		if err := walkGrepRoot(ctx, absRoot, target, re, &outLines, matchesPerFile, &truncated); err != nil {
			return grepFilesResult{}, err
		}
	}

	if len(outLines) == 0 {
		return grepFilesResult{Output: "no matches"}, nil
	}
	var sb strings.Builder
	for _, line := range outLines {
		if sb.Len()+len(line)+1 > maxGrepOutputBytes {
			truncated = true
			break
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	if truncated {
		appendTruncatedFileCounts(&sb, matchesPerFile)
	}
	return grepFilesResult{Output: sb.String()}, nil
}

func walkGrepRoot(ctx *aflow.Context, absRoot, target string, re *regexp.Regexp,
	outLines *[]string, matchesPerFile map[string]int, truncated *bool) error {
	return filepath.WalkDir(target, func(path string, d fs.DirEntry, walkErr error) error {
		if ctx != nil && ctx.Context != nil {
			if err := ctx.Context.Err(); err != nil {
				return err
			}
		}
		if walkErr != nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || (strings.HasPrefix(d.Name(), ".") && path != absRoot) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !isSearchableSourceFile(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > maxGrepFileBytes {
			return nil
		}
		relPath, err := filepath.Rel(absRoot, path)
		if err != nil {
			return nil
		}
		grepSingleFile(absRoot, filepath.ToSlash(relPath), re, outLines, matchesPerFile, truncated)
		return nil
	})
}

// usesRE2OnlySyntax reports whether expr contains RE2/PCRE constructs that POSIX ERE
// (`git grep --extended-regexp`) does not interpret the same way (alphanumeric escapes
// like \d/\s/\w/\b/\t/\n/\Q, backslash escapes inside [...], lazy quantifiers *?/+?/??/}?,
// or (?...) groups). For such expressions we fall back to Go's regexp walker.
func usesRE2OnlySyntax(expr string) bool {
	escaped := false
	inClass := false
	classStart := -1
	prevQuantifier := false
	for i := range len(expr) {
		ch := expr[i]
		if inClass {
			if ch == '\\' {
				return true
			}
			if ch == ']' && i > classStart && (i != classStart+1 || expr[classStart] != '^') {
				inClass = false
			}
			prevQuantifier = false
			continue
		}
		if escaped {
			escaped = false
			prevQuantifier = false
			if isRE2EscapeChar(ch) {
				return true
			}
			continue
		}
		switch ch {
		case '\\':
			escaped = true
			prevQuantifier = false
		case '[':
			inClass = true
			classStart = i + 1
			prevQuantifier = false
		case '{':
			if !isValidEREQuantifier(expr[i:]) {
				return true
			}
			prevQuantifier = false
		case '(':
			if i+1 < len(expr) && expr[i+1] == '?' {
				return true
			}
			prevQuantifier = false
		case '?':
			if prevQuantifier {
				return true
			}
			prevQuantifier = true
		case '*', '+', '}':
			prevQuantifier = true
		default:
			prevQuantifier = false
		}
	}
	return false
}

func isRE2EscapeChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') || ch == '<' || ch == '>'
}

func isValidEREQuantifier(s string) bool {
	// Valid POSIX ERE bound: {m}, {m,}, or {m,n} with digits only.
	end := strings.IndexByte(s, '}')
	if end <= 1 {
		return false
	}
	body := s[1:end]
	comma := false
	digitsBefore := false
	for i := range len(body) {
		c := body[i]
		if c >= '0' && c <= '9' {
			if !comma {
				digitsBefore = true
			}
			continue
		}
		if c == ',' && !comma && digitsBefore {
			comma = true
			continue
		}
		return false
	}
	return digitsBefore
}

// tryGitGrep uses multithreaded `git grep --untracked` when KernelSrc is a git repo,
// avoiding slow single-threaded directory walks across large kernel trees while still
// matching untracked files added by patches and respecting .gitignore.
// For RE2-only patterns (such as \b, \d, \t, (?i), lazy quantifiers), it uses
// --perl-regexp (libpcre2) and falls back to the Go regexp walker if git lacks PCRE support.
func tryGitGrep(absRoot, expr string, roots []string) (grepFilesResult, bool, error) {
	if _, err := os.Stat(filepath.Join(absRoot, ".git")); err != nil {
		return grepFilesResult{}, false, nil
	}
	regexFlag := "--extended-regexp"
	if usesRE2OnlySyntax(expr) {
		regexFlag = "--perl-regexp"
	}
	cmdArgs := []string{
		"grep", "--untracked", regexFlag, "--line-number",
		"--show-function", "-C1", "-e", expr, "--",
	}
	var pathspecs []string
	wholeRepo := false
	for _, r := range roots {
		rel, err := filepath.Rel(absRoot, r)
		if err != nil {
			continue
		}
		if rel == "." {
			wholeRepo = true
			break
		}
		pathspecs = append(pathspecs, filepath.ToSlash(rel))
	}
	if !wholeRepo {
		cmdArgs = append(cmdArgs, pathspecs...)
	}
	output, err := vcs.SandboxedGit(absRoot).RunTimeout(time.Minute, cmdArgs...)
	if err != nil {
		if exitErr := new(exec.ExitError); errors.As(err, &exitErr) &&
			exitErr.ExitCode() == 1 && len(output) == 0 {
			return grepFilesResult{Output: "no matches"}, true, nil
		}
		// Expression syntax was already validated with regexp.Compile; fall back
		// to the Go regexp filesystem walker on any unexpected git error.
		return grepFilesResult{}, false, nil
	}
	if len(output) == 0 {
		return grepFilesResult{Output: "no matches"}, true, nil
	}
	var sb strings.Builder
	matchesPerFile := make(map[string]int)
	lineCount := 0
	truncated := false
	for rawLine := range bytes.Lines(output) {
		line := strings.TrimRight(string(rawLine), "\r\n")
		if file, isMatch := parseGitGrepMatchFile(line); isMatch {
			matchesPerFile[file]++
		}
		if truncated {
			continue
		}
		if len(line) > maxGrepLineLen {
			line = truncateUTF8(line, maxGrepLineLen)
		}
		if lineCount >= maxGrepOutputLines || sb.Len()+len(line)+1 > maxGrepOutputBytes {
			truncated = true
			continue
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
		lineCount++
	}
	if truncated {
		appendTruncatedFileCounts(&sb, matchesPerFile)
	}
	return grepFilesResult{Output: sb.String()}, true, nil
}

func parseGitGrepMatchFile(line string) (string, bool) {
	colon := strings.IndexByte(line, ':')
	if colon <= 0 {
		return "", false
	}
	rest := line[colon+1:]
	colon2 := strings.IndexByte(rest, ':')
	if colon2 <= 0 {
		return "", false
	}
	for i := range colon2 {
		if rest[i] < '0' || rest[i] > '9' {
			return "", false
		}
	}
	return line[:colon], true
}

func appendTruncatedFileCounts(sb *strings.Builder, matchesPerFile map[string]int) {
	sb.WriteString("\n... output truncated; matches per file:\n")
	type fileCount struct {
		file  string
		count int
	}
	var fileCounts []fileCount
	for f, n := range matchesPerFile {
		fileCounts = append(fileCounts, fileCount{file: f, count: n})
	}
	slices.SortFunc(fileCounts, func(a, b fileCount) int {
		if a.count != b.count {
			return b.count - a.count
		}
		return strings.Compare(a.file, b.file)
	})
	for i, fc := range fileCounts {
		if i >= 20 {
			fmt.Fprintf(sb, "... (%d more files)\n", len(fileCounts)-i)
			break
		}
		fmt.Fprintf(sb, "  %s: %d matches\n", fc.file, fc.count)
	}
}

func collectGrepRoots(kernelSrc string, prefixes []string) ([]string, error) {
	prefixes = slices.DeleteFunc(slices.Clone(prefixes), func(p string) bool {
		return strings.TrimSpace(p) == ""
	})
	var roots []string
	for _, p := range prefixes {
		resolved, err := resolveKernelPath(kernelSrc, p)
		if err != nil {
			return nil, err
		}
		if info, err := os.Lstat(resolved); err != nil || info.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		if !slices.Contains(roots, resolved) {
			roots = append(roots, resolved)
		}
	}
	if len(roots) == 0 && len(prefixes) > 0 {
		return nil, aflow.BadCallError("none of the requested PathPrefixes exist in the kernel source tree")
	}
	if len(roots) == 0 {
		root, err := resolveKernelPath(kernelSrc, "")
		if err != nil {
			return nil, err
		}
		roots = append(roots, root)
	}
	return roots, nil
}

func grepSingleFile(absRoot, relPath string, re *regexp.Regexp,
	outLines *[]string, matchesPerFile map[string]int, truncated *bool) {
	data, err := osutil.ReadFileInRoot(absRoot, relPath)
	if err != nil || bytes.IndexByte(data[:min(len(data), 1024)], 0) >= 0 {
		return
	}
	if !re.Match(data) {
		return
	}
	lines := strings.Split(string(data), "\n")
	var matchIdx []int
	for i, line := range lines {
		if re.MatchString(line) {
			matchIdx = append(matchIdx, i)
		}
	}
	if len(matchIdx) == 0 {
		return
	}
	matchesPerFile[relPath] += len(matchIdx)
	if len(*outLines) >= maxGrepOutputLines {
		*truncated = true
		return
	}

	printed := make(map[int]bool, len(matchIdx)*3)
	for _, idx := range matchIdx {
		start := max(0, idx-1)
		end := min(len(lines)-1, idx+1)
		for ln := start; ln <= end; ln++ {
			if printed[ln] {
				continue
			}
			if len(*outLines) >= maxGrepOutputLines {
				*truncated = true
				return
			}
			printed[ln] = true
			sep := "-"
			if ln == idx {
				sep = ":"
			}
			text := lines[ln]
			if len(text) > maxGrepLineLen {
				text = truncateUTF8(text, maxGrepLineLen)
			}
			*outLines = append(*outLines, fmt.Sprintf("%s:%d%s%s", relPath, ln+1, sep, text))
		}
	}
}

func readKernelSource(ctx *aflow.Context, state srcToolState, args readSourceArgs) (readSourceResult, error) {
	covProvider := lineCoverageFromContext(ctx)
	file := strings.TrimSpace(args.File)
	funcName := strings.TrimSpace(args.Function)
	first := args.FirstLine
	count := args.LineCount
	funcStart, funcEnd := 0, 0

	if funcName != "" {
		if covProvider == nil {
			return readSourceResult{}, aflow.BadCallError(
				"function lookup is unavailable without DWARF coverage; use grep-files + File/FirstLine")
		}
		loc := covProvider.FunctionLocation(funcName)
		if !loc.Found {
			return readSourceResult{}, aflow.BadCallError(
				"function %q not found in DWARF symbols (may be inlined, static, or compiled out by kernel config); "+
					"use grep-files to find its File/FirstLine and call read-source with File", funcName)
		}
		if loc.Uninstrumented {
			hint := ""
			if loc.File != "" {
				hint = fmt.Sprintf(" in %s", loc.File)
			}
			return readSourceResult{}, aflow.BadCallError(
				"function %q exists in the kernel binary%s but has NO KCOV coverage callbacks "+
					"(KCOV instrumentation is disabled for this function/file); "+
					"use grep-files + read-source(File, FirstLine) to read its source without coverage markers",
				funcName, hint)
		}
		file = loc.File
		funcStart, funcEnd = loc.StartLine, loc.EndLine
		if first <= 0 {
			first = loc.StartLine
		}
		if count <= 0 {
			count = loc.EndLine - first + 1
		}
	}
	if file == "" {
		return readSourceResult{}, aflow.BadCallError("either File or Function must be provided")
	}

	if _, err := resolveKernelPath(state.KernelSrc, file); err != nil {
		return readSourceResult{}, err
	}
	cleanRel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(file)))
	data, err := osutil.ReadFileInRoot(state.KernelSrc, cleanRel)
	if err != nil {
		if errno, ok := errors.AsType[syscall.Errno](err); ok && errno == syscall.EISDIR {
			return readSourceResult{}, aflow.BadCallError("%q is a directory; use codesearch-dir-index to list it", file)
		}
		return readSourceResult{}, aflow.BadCallError("failed to read %q: %v", file, err)
	}

	first = max(1, first)
	if count <= 0 {
		count = defaultReadSrcLines
	}
	count = min(count, maxReadSourceLines)
	last := first + count - 1

	var lineCov map[int]bool
	var covErr error
	if covProvider != nil {
		lineCov, covErr = covProvider.FileLineCoverage(cleanRel)
	}

	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(data) == 0 {
		lines = nil
	}
	var sb strings.Builder
	lastRead := 0
	covered, instrumented := 0, 0
	for i := first - 1; i < len(lines) && i < last; i++ {
		lineNum := i + 1
		lastRead = lineNum
		tag := "   "
		if isCov, ok := lineCov[lineNum]; ok {
			instrumented++
			if isCov {
				covered++
				tag = "[+]"
			} else {
				tag = "[!]"
			}
		}
		fmt.Fprintf(&sb, "%s %5d | %s\n", tag, lineNum, strings.TrimSuffix(lines[i], "\r"))
	}
	loc := formatReadSourceLocation(readSourceLocInfo{
		rel:          cleanRel,
		first:        first,
		lastRead:     lastRead,
		covered:      covered,
		instrumented: instrumented,
		hasCov:       covProvider != nil,
		covErr:       covErr,
		funcName:     funcName,
		funcStart:    funcStart,
		funcEnd:      funcEnd,
	})
	if sb.Len() == 0 {
		return readSourceResult{
			Location: loc,
			Contents: fmt.Sprintf("(file %s has %d lines; requested %d..%d)\n", cleanRel, len(lines), first, last),
		}, nil
	}
	return readSourceResult{Location: loc, Contents: sb.String()}, nil
}

type readSourceLocInfo struct {
	rel          string
	first        int
	lastRead     int
	covered      int
	instrumented int
	hasCov       bool
	covErr       error
	funcName     string
	funcStart    int
	funcEnd      int
}

func formatReadSourceLocation(info readSourceLocInfo) string {
	var loc string
	end := max(info.first, info.lastRead)
	switch {
	case !info.hasCov:
		loc = fmt.Sprintf("%s:%d..%d (DWARF coverage unavailable)", info.rel, info.first, end)
	case info.covErr != nil:
		loc = fmt.Sprintf("%s:%d..%d (line coverage unavailable: %v)", info.rel, info.first, end, info.covErr)
	case info.instrumented == 0:
		loc = fmt.Sprintf("%s:%d..%d (NO KCOV coverage callbacks in this range — KCOV may be disabled "+
			"for this file/function, or the code is inlined/compiled out; absence of [+] does NOT mean uncovered)",
			info.rel, info.first, end)
	default:
		loc = fmt.Sprintf("%s:%d..%d (%d / %d instrumented lines covered)",
			info.rel, info.first, end, info.covered, info.instrumented)
	}
	if info.funcName != "" {
		if info.funcEnd > info.lastRead && info.lastRead > 0 {
			loc = fmt.Sprintf("%s (%s spans %d..%d)", loc, info.funcName, info.funcStart, info.funcEnd)
		} else {
			loc = fmt.Sprintf("%s (%s)", loc, info.funcName)
		}
	}
	return loc
}
