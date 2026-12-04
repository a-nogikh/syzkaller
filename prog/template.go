// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"cmp"
	"fmt"
	"maps"
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/google/syzkaller/pkg/hash"
)

// PatchGuidance holds structured, validated LLM fuzzing templates for a kernel patch.
// It steers a bounded fraction of generation and mutation without locking any calls
// or replacing standard coverage-guided exploration.
type PatchGuidance struct {
	Templates []*CallTemplate
}

type CallTemplate struct {
	ID     string
	Intent string
	Steps  []TemplateStep

	Execs         atomic.Uint64
	NewSignalHits atomic.Uint64
}

type TemplateStep struct {
	Syscall *Syscall
	Fields  []FieldConstraint
	// Optional index of an earlier TemplateStep whose produced (or referenced) resource
	// or VMA should be reused as input to this step (-1 means any compatible live resource).
	UseResourceFromStep int
	UseVmaFromStep      int
	Async               bool
}

type FieldConstraint struct {
	Field   string
	IntVal  uint64
	MaskSet uint64
	HasInt  bool
	StrVal  string
}

// Fingerprint returns a deterministic digest of the guidance policy content
// (ignoring runtime telemetry counters) so callers can detect policy changes.
func (g *PatchGuidance) Fingerprint() string {
	if g == nil {
		return ""
	}
	var sb strings.Builder
	var tmpls []*CallTemplate
	for _, t := range g.Templates {
		if t != nil {
			tmpls = append(tmpls, t)
		}
	}
	slices.SortStableFunc(tmpls, func(a, b *CallTemplate) int {
		return cmp.Compare(a.ID, b.ID)
	})
	for _, t := range tmpls {
		fmt.Fprintf(&sb, "T:%s|", t.ID)
		for _, st := range t.Steps {
			name := ""
			if st.Syscall != nil {
				name = st.Syscall.Name
			}
			fmt.Fprintf(&sb, "S:%s:%d:%d:%v[", name, st.UseResourceFromStep, st.UseVmaFromStep, st.Async)
			for _, f := range st.Fields {
				fmt.Fprintf(&sb, "F:%s=%d/%d/%v/%q,", f.Field, f.IntVal, f.MaskSet, f.HasInt, f.StrVal)
			}
			sb.WriteString("];")
		}
	}
	return hash.String([]byte(sb.String()))
}

// ChooseTemplate selects a template weighted by its signal yield per 1k executions:
// weight = (1 + 4 * NewSignalHits) / (1 + Execs / 1000).
func (g *PatchGuidance) ChooseTemplate(rnd *rand.Rand) *CallTemplate {
	if g == nil || len(g.Templates) == 0 {
		return nil
	}
	valid := make([]*CallTemplate, 0, len(g.Templates))
	weights := make([]float64, 0, len(g.Templates))
	var total float64
	for _, t := range g.Templates {
		if t == nil || len(t.Steps) == 0 {
			continue
		}
		hits := float64(t.NewSignalHits.Load())
		execs := float64(t.Execs.Load())
		w := (1.0 + 4.0*hits) / (1.0 + execs/1000.0)
		total += w
		valid = append(valid, t)
		weights = append(weights, total)
	}
	if len(valid) == 0 {
		return nil
	}
	goal := rnd.Float64() * total
	idx, _ := slices.BinarySearch(weights, goal)
	if idx >= len(valid) {
		idx = len(valid) - 1
	}
	return valid[idx]
}

// AllTemplatesStalled reports whether every non-empty template has run at least
// minExecs times without discovering any new stable corpus signal.
func (g *PatchGuidance) AllTemplatesStalled(minExecs uint64) bool {
	if g == nil || len(g.Templates) == 0 {
		return false
	}
	hasValid := false
	for _, t := range g.Templates {
		if t == nil || len(t.Steps) == 0 {
			continue
		}
		hasValid = true
		if t.Execs.Load() < minExecs || t.NewSignalHits.Load() > 0 {
			return false
		}
	}
	return hasValid
}

func trimConstQuotes(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

// ResolveConstExpr resolves a symbolic constant, numeric literal, or bitwise-OR
// expression (e.g. "PROT_READ|PROT_WRITE", "0xeb1a", "-1") against target.ConstMap.
func ResolveConstExpr(target *Target, expr string) (val uint64, isBitOr bool, err error) {
	expr = trimConstQuotes(expr)
	if expr == "" {
		return 0, false, fmt.Errorf("empty constant expression")
	}
	parts := strings.Split(expr, "|")
	isBitOr = len(parts) > 1
	for _, raw := range parts {
		tok := trimConstQuotes(raw)
		if tok == "" {
			return 0, false, fmt.Errorf("empty term in %q", expr)
		}
		invert := false
		if strings.HasPrefix(tok, "~") {
			invert = true
			tok = trimConstQuotes(tok[1:])
		}
		term, ok := resolveSingleConst(target, tok)
		if !ok {
			return 0, false, fmt.Errorf("unknown constant %q", tok)
		}
		if invert {
			term = ^term
		}
		val |= term
	}
	return val, isBitOr, nil
}

func resolveSingleConst(target *Target, tok string) (uint64, bool) {
	if target != nil && target.ConstMap != nil {
		if v, ok := target.ConstMap[tok]; ok {
			return v, true
		}
	}
	if strings.HasPrefix(tok, "-") {
		if sv, err := strconv.ParseInt(tok, 0, 64); err == nil {
			return uint64(sv), true
		}
		return 0, false
	}
	if uv, err := strconv.ParseUint(tok, 0, 64); err == nil {
		return uv, true
	}
	return 0, false
}

// SyscallFieldNames returns the distinct argument, struct-field, and union-option
// names reachable within meta.Args up to maxDepth struct/union nesting levels.
func SyscallFieldNames(meta *Syscall, maxDepth int) []string {
	if meta == nil {
		return nil
	}
	seen := make(map[string]bool)
	visited := make(map[Type]int)
	var walk func(t Type, depth int)
	walk = func(t Type, depth int) {
		if t == nil || depth > maxDepth {
			return
		}
		if prevDepth, ok := visited[t]; ok && prevDepth <= depth {
			return
		}
		visited[t] = depth
		switch typ := t.(type) {
		case *PtrType:
			walk(typ.Elem, depth)
		case *ArrayType:
			walk(typ.Elem, depth)
		case *StructType:
			for _, f := range typ.Fields {
				if f.Name != "" {
					seen[f.Name] = true
				}
				walk(f.Type, depth+1)
			}
		case *UnionType:
			for _, f := range typ.Fields {
				if f.Name != "" {
					seen[f.Name] = true
				}
				walk(f.Type, depth+1)
			}
		}
	}
	for _, f := range meta.Args {
		if f.Name != "" {
			seen[f.Name] = true
		}
		walk(f.Type, 1)
	}
	return slices.Sorted(maps.Keys(seen))
}

// SyscallHasField reports whether fieldName matches any top-level argument,
// nested struct field, or union branch name in meta.
func SyscallHasField(meta *Syscall, fieldName string) bool {
	if meta == nil || fieldName == "" {
		return false
	}
	visited := make(map[Type]bool)
	var walk func(t Type) bool
	walk = func(t Type) bool {
		if t == nil || visited[t] {
			return false
		}
		visited[t] = true
		switch typ := t.(type) {
		case *PtrType:
			return walk(typ.Elem)
		case *ArrayType:
			return walk(typ.Elem)
		case *StructType:
			for _, f := range typ.Fields {
				if f.Name == fieldName || walk(f.Type) {
					return true
				}
			}
		case *UnionType:
			for _, f := range typ.Fields {
				if f.Name == fieldName || walk(f.Type) {
					return true
				}
			}
		}
		return false
	}
	for _, f := range meta.Args {
		if f.Name == fieldName || walk(f.Type) {
			return true
		}
	}
	return false
}

// GenerateGuided generates a new program combining a chosen CallTemplate with
// optional corpus prefixes, resource/VMA wiring, and random ChoiceTable calls.
func (target *Target) GenerateGuided(rs rand.Source, ncalls int, ct *ChoiceTable,
	corpus []*Prog, g *PatchGuidance) (*Prog, *CallTemplate) {
	if ct == nil {
		ct = target.DefaultChoiceTable()
	}
	tmpl := g.ChooseTemplate(rand.New(rs))
	if tmpl == nil {
		if len(ct.calls) == 0 {
			return &Prog{Target: target}, nil
		}
		return target.Generate(rs, ncalls, ct), nil
	}
	r := newRand(target, rs)
	limit := min(max(1, ncalls), MaxCalls)
	p, s := seedProgFromCorpusPrefix(target, r, ct, corpus, len(tmpl.Steps), limit)

	instantiatedAny := false
	stepCalls := make([]*Call, len(tmpl.Steps))
	for i, step := range tmpl.Steps {
		if len(p.Calls) >= limit {
			break
		}
		remainingAfter := len(tmpl.Steps) - 1 - i
		stepBudget := max(1, limit-len(p.Calls)-remainingAfter)
		calls, mainCall := instantiateStep(r, s, corpus, step, stepCalls[:i], stepBudget)
		if len(calls) == 0 {
			continue
		}
		// Never append an overflowing helper chain whose mainCall would be chopped off
		// by trimToNCalls, leaving only orphaned prerequisite calls behind.
		if len(p.Calls)+len(calls) > limit {
			detachCalls(calls)
			continue
		}
		if mainCall != nil {
			instantiatedAny = true
		}
		appendAnalyzedCalls(p, s, calls)
		stepCalls[i] = mainCall
		// Creative interleaving: 15% chance to insert a ChoiceTable call between steps
		// when enough budget remains so extra resource ctors do not crowd out later steps.
		if i+1 < len(tmpl.Steps) && len(ct.calls) > 0 &&
			len(p.Calls)+(len(tmpl.Steps)-i)*3 < limit && r.nOutOf(3, 20) {
			appendAnalyzedCalls(p, s, r.generateCall(s, p, len(p.Calls)))
		}
	}

	// Creative tail exploration: 60% chance to append 1..3 ChoiceTable calls
	// that consume the resources/VMAs created by the template.
	if len(ct.calls) > 0 && len(p.Calls) < limit && r.nOutOf(3, 5) {
		for range 1 + r.Intn(3) {
			if len(p.Calls) >= limit {
				break
			}
			appendAnalyzedCalls(p, s, r.generateCall(s, p, len(p.Calls)))
		}
	}

	if len(p.Calls) == 0 {
		if len(ct.calls) == 0 {
			return &Prog{Target: target}, nil
		}
		return target.Generate(rs, ncalls, ct), nil
	}
	trimToNCalls(p, limit)
	if len(p.Calls) == 1 && p.Calls[0].Props.Async {
		p.Calls[0].Props.Async = false
	}
	p.sanitizeFix()
	p.debugValidate()
	if !instantiatedAny {
		tmpl = nil
	}
	return p, tmpl
}

func seedProgFromCorpusPrefix(target *Target, r *randGen, ct *ChoiceTable,
	corpus []*Prog, numSteps, limit int) (*Prog, *state) {
	if len(corpus) > 0 && r.bin() {
		p0 := corpus[r.Intn(len(corpus))]
		if len(p0.Calls) > 0 {
			prefixLen := min(len(p0.Calls), 1+r.Intn(min(6, len(p0.Calls))))
			if prefixLen+numSteps > limit {
				prefixLen = max(0, limit-numSteps)
			}
			if prefixLen > 0 && callsAllowedInCT(ct, p0.Calls[:prefixLen]) {
				p := p0.Clone()
				trimToNCalls(p, prefixLen)
				return p, analyze(ct, corpus, p, nil)
			}
		}
	}
	return &Prog{Target: target}, newState(target, ct, corpus)
}

func syscallAllowedInCT(ct *ChoiceTable, meta *Syscall) bool {
	if meta == nil || meta.Attrs.Disabled {
		return false
	}
	if ct == nil || meta.Attrs.NoGenerate {
		return true
	}
	return ct.Generatable(meta.ID)
}

func callsAllowedInCT(ct *ChoiceTable, calls []*Call) bool {
	for _, c := range calls {
		if c == nil || !syscallAllowedInCT(ct, c.Meta) {
			return false
		}
	}
	return true
}

func appendAnalyzedCalls(p *Prog, s *state, calls []*Call) {
	for _, c := range calls {
		s.analyze(c)
		p.Calls = append(p.Calls, c)
	}
}

func (ctx *mutator) applyTemplate() bool {
	if ctx.opts.Guidance == nil {
		return false
	}
	tmpl := ctx.opts.Guidance.ChooseTemplate(ctx.r.Rand)
	if tmpl == nil || len(tmpl.Steps) == 0 {
		return false
	}
	p, r := ctx.p, ctx.r

	// 25% when multi-step: pick a contiguous 1..3 step sub-slice;
	// otherwise instantiate the full template (using corpus donor borrowing for step 0 when available).
	startStep, endStep := 0, len(tmpl.Steps)
	if len(tmpl.Steps) > 2 && r.oneOf(4) {
		sliceLen := 1 + r.Intn(min(3, len(tmpl.Steps)))
		startStep = r.Intn(len(tmpl.Steps) - sliceLen + 1)
		endStep = startStep + sliceLen
	}
	wantSteps := endStep - startStep
	// Reserve room for template steps without mutating p before instantiation succeeds.
	if ctx.ncalls <= 1 {
		return false
	}
	keep := min(len(p.Calls), max(1, ctx.ncalls-wantSteps*2-2))
	if keep >= ctx.ncalls {
		return false
	}

	// Choose an insertion point biased towards the end of the kept prefix so template
	// steps can consume resources/VMAs already established in ctx.p.
	insertIdx := r.biasedRand(keep+1, 5)
	var beforeCall *Call
	if insertIdx < len(p.Calls) {
		beforeCall = p.Calls[insertIdx]
	}
	s := analyze(ctx.ct, ctx.corpus, p, beforeCall)

	stepCalls := make([]*Call, len(tmpl.Steps))
	// Account for the kept prefix length when budgeting inserted calls.
	origLen := len(p.Calls)
	trimSlack := origLen - keep
	inserted := ctx.instantiateStepRange(s, tmpl.Steps, startStep, endStep, stepCalls, ctx.ncalls+trimSlack)
	if len(inserted) == 0 {
		return false
	}
	if len(p.Calls) > keep {
		trimToNCalls(p, keep)
		if insertIdx >= len(p.Calls) {
			beforeCall = nil
		}
	}
	p.insertBefore(beforeCall, inserted)
	trimToNCalls(p, ctx.ncalls)
	if ctx.opts.UsedTemplate != nil {
		*ctx.opts.UsedTemplate = tmpl
	}
	return true
}

func (ctx *mutator) instantiateStepRange(s *state, steps []TemplateStep,
	startStep, endStep int, stepCalls []*Call, maxTotalCalls int) []*Call {
	var out []*Call
	for stepIdx := startStep; stepIdx < endStep; stepIdx++ {
		used := len(ctx.p.Calls) + len(out)
		if used >= maxTotalCalls {
			break
		}
		remainingAfter := endStep - 1 - stepIdx
		stepBudget := max(1, maxTotalCalls-used-remainingAfter)
		calls, mainCall := instantiateStep(ctx.r, s, ctx.corpus, steps[stepIdx], stepCalls[:stepIdx], stepBudget)
		if len(calls) == 0 {
			continue
		}
		if used+len(calls) > maxTotalCalls {
			detachCalls(calls)
			continue
		}
		for _, c := range calls {
			s.analyze(c)
			out = append(out, c)
		}
		stepCalls[stepIdx] = mainCall
	}
	return out
}

func trimToNCalls(p *Prog, ncalls int) {
	for len(p.Calls) > ncalls {
		p.RemoveCall(len(p.Calls) - 1)
	}
}

func detachCalls(calls []*Call) {
	for _, c := range slices.Backward(calls) {
		if c == nil {
			continue
		}
		for _, arg := range c.Args {
			removeArg(arg)
		}
		if c.Ret != nil {
			removeArg(c.Ret)
		}
	}
}

func generateCompactStepCalls(r *randGen, s *state, meta *Syscall, maxStepCalls int) []*Call {
	const maxAttempts = 4
	targetLen := min(2, max(1, maxStepCalls))
	var best []*Call
	for range maxAttempts {
		calls := r.generateParticularCallUnsafe(s, meta)
		if len(calls) == 0 {
			continue
		}
		if !callsAllowedInCT(s.ct, calls) {
			detachCalls(calls)
			continue
		}
		if len(best) == 0 || len(calls) < len(best) {
			detachCalls(best)
			best = calls
		} else {
			detachCalls(calls)
		}
		if len(best) <= targetLen {
			break
		}
	}
	return best
}

func instantiateStep(r *randGen, s *state, corpus []*Prog, step TemplateStep,
	priorStepCalls []*Call, maxStepCalls int) ([]*Call, *Call) {
	meta := step.Syscall
	if !syscallAllowedInCT(s.ct, meta) {
		return nil, nil
	}

	// Prefer borrowing rich setup calls (always for NoGenerate calls, and 50% of the
	// time for complex pointer/descriptor calls when available in the corpus and no
	// compatible input resource is already live in state).
	canBorrow := meta.Attrs.NoGenerate ||
		(step.UseResourceFromStep < 0 && !stateHasCompatibleInputResource(s, meta) &&
			r.bin() && isComplexSetupCall(meta))
	if len(corpus) > 0 && canBorrow {
		maxChain := 4
		if meta.Attrs.NoGenerate {
			maxChain = 6
		}
		requireTyped := len(step.Fields) > 0 && !meta.Attrs.NoGenerate
		if donorCalls, donorMain := borrowDonorChain(
			r, s, corpus, meta, maxChain, meta.Attrs.NoGenerate, requireTyped,
		); donorMain != nil {
			return modifyDonorStep(r, s, donorCalls, donorMain, step, priorStepCalls), donorMain
		}
	}
	if meta.Attrs.NoGenerate {
		return nil, nil
	}

	calls := generateCompactStepCalls(r, s, meta, maxStepCalls)
	if len(calls) == 0 {
		return nil, nil
	}
	mainCall := calls[len(calls)-1]
	prefixCalls := calls[:len(calls)-1]
	sLocal := cloneStateForStep(s)
	for _, pc := range prefixCalls {
		sLocal.analyze(pc)
	}
	extra := applyStepModifications(r, sLocal, mainCall, step, priorStepCalls)
	if len(prefixCalls) > 0 {
		prefixCalls = pruneUnusedPrefixCalls(prefixCalls, mainCall, extra)
	}
	if len(extra) > 0 || len(prefixCalls) != len(calls)-1 {
		calls = slices.Concat(prefixCalls, extra, []*Call{mainCall})
	}
	return calls, mainCall
}

func stateHasCompatibleInputResource(s *state, meta *Syscall) bool {
	if s == nil || meta == nil {
		return false
	}
	for _, field := range meta.Args {
		rt, ok := field.Type.(*ResourceType)
		if !ok || rt.Desc == nil || field.Dir(DirIn) == DirOut {
			continue
		}
		// Only treat specialized resources (not generic "fd") as strong reuse signals
		// so generic ioctl/sendmsg calls can still borrow rich setups when appropriate.
		if rt.Desc.Name == "fd" {
			continue
		}
		for resName, resList := range s.resources {
			if len(resList) > 0 && s.target.isCompatibleResource(rt.Desc.Name, resName) {
				return true
			}
		}
	}
	return false
}

func stepSetsMapAnonymous(target *Target, step TemplateStep) bool {
	if target == nil || step.Syscall == nil || step.Syscall.Name != "mmap" {
		return false
	}
	anonBit, ok := target.ConstMap["MAP_ANONYMOUS"]
	if !ok || anonBit == 0 {
		return false
	}
	for _, fc := range step.Fields {
		if fc.Field == "flags" && (fc.IntVal&anonBit != 0 || fc.MaskSet&anonBit != 0) {
			return true
		}
	}
	return false
}

func clearMmapAnonFd(c *Call) {
	if c == nil || c.Meta == nil || c.Meta.Name != "mmap" {
		return
	}
	for i, arg := range c.Args {
		if i < len(c.Meta.Args) && c.Meta.Args[i].Name == "fd" {
			if ra, ok := arg.(*ResultArg); ok && ra.Dir() != DirOut {
				if rt, ok := ra.Type().(*ResourceType); ok && slices.Contains(rt.SpecialValues(), ^uint64(0)) {
					replaceResultArg(ra, MakeResultArg(ra.Type(), ra.Dir(), nil, ^uint64(0)))
				}
			}
			return
		}
	}
}

func pruneUnusedPrefixCalls(prefix []*Call, mainCall *Call, extra []*Call) []*Call {
	if len(prefix) == 0 || mainCall == nil {
		return prefix
	}
	related := make(map[*ResultArg]bool)
	recordRefs := func(c *Call) {
		ForeachArg(c, func(arg Arg, _ *ArgCtx) {
			if a, ok := arg.(*ResultArg); ok && a.Res != nil {
				related[a.Res] = true
			}
		})
	}
	recordRefs(mainCall)
	for _, ec := range extra {
		if ec != nil {
			recordRefs(ec)
		}
	}
	keep := make([]bool, len(prefix))
	for i, c := range slices.Backward(prefix) {
		var upstream []*ResultArg
		ForeachArg(c, func(arg Arg, _ *ArgCtx) {
			a, ok := arg.(*ResultArg)
			if !ok {
				return
			}
			if related[a] || (a.Res != nil && related[a.Res]) {
				keep[i] = true
			}
			if a.Res != nil && !related[a.Res] {
				upstream = append(upstream, a.Res)
			}
		})
		if keep[i] {
			for _, res := range upstream {
				related[res] = true
			}
		}
	}
	var out []*Call
	for i, c := range prefix {
		if keep[i] {
			out = append(out, c)
			continue
		}
		for _, arg := range c.Args {
			removeArg(arg)
		}
		if c.Ret != nil {
			removeArg(c.Ret)
		}
	}
	return out
}

func modifyDonorStep(r *randGen, s *state, donorCalls []*Call, donorMain *Call,
	step TemplateStep, priorStepCalls []*Call) []*Call {
	sLocal := cloneStateForStep(s)
	for _, dc := range donorCalls {
		if dc == donorMain {
			break
		}
		sLocal.analyze(dc)
	}
	extra := applyStepModifications(r, sLocal, donorMain, step, priorStepCalls)
	var out []*Call
	for _, dc := range donorCalls {
		if dc == donorMain {
			out = append(out, extra...)
		}
		out = append(out, dc)
	}
	return out
}

func isComplexSetupCall(meta *Syscall) bool {
	if strings.HasPrefix(meta.CallName, "syz_") ||
		meta.CallName == "sendmsg" ||
		meta.CallName == "ioctl" ||
		meta.CallName == "setsockopt" ||
		meta.CallName == "mount" {
		return true
	}
	return false
}

// cloneStateForStep creates a shallow state view sharing ma/va allocations so
// helper calls generated during field patching never overlap addresses with s.
func cloneStateForStep(s *state) *state {
	s2 := &state{
		target:    s.target,
		ct:        s.ct,
		corpus:    s.corpus,
		files:     make(map[string]bool, len(s.files)),
		resources: make(map[string][]*ResultArg, len(s.resources)),
		strings:   make(map[string]bool, len(s.strings)),
		ma:        s.ma,
		va:        s.va,
	}
	maps.Copy(s2.files, s.files)
	maps.Copy(s2.strings, s.strings)
	for k, v := range s.resources {
		s2.resources[k] = slices.Clone(v)
	}
	return s2
}

// borrowDonorChain searches up to 16 random corpus programs (or all of corpus when
// scanAll is true) for a call to meta, clones that program, strips unrelated calls
// while preserving resource-producing ancestors, and relocates pointers onto s.
// When requireTyped is true, ANY-squashed calls are skipped so field constraints can apply.
func borrowDonorChain(r *randGen, s *state, corpus []*Prog, meta *Syscall,
	maxChain int, scanAll, requireTyped bool) ([]*Call, *Call) {
	limit := min(16, len(corpus))
	if scanAll {
		limit = len(corpus)
	}
	var indices []int
	if scanAll || len(corpus) <= limit*2 {
		indices = r.Perm(len(corpus))[:limit]
	} else {
		indices = make([]int, 0, limit)
		seen := make(map[int]struct{}, limit)
		for len(indices) < limit {
			idx := r.Intn(len(corpus))
			if _, dup := seen[idx]; dup {
				continue
			}
			seen[idx] = struct{}{}
			indices = append(indices, idx)
		}
	}
	for _, pIdx := range indices {
		cand := corpus[pIdx]
		matchPos := -1
		for i, c := range cand.Calls {
			if c.Meta == meta && (!requireTyped || !r.target.CallContainsAny(c)) {
				matchPos = i
				break
			}
		}
		if matchPos < 0 {
			continue
		}
		cloned := extractDonorChainProg(cand, matchPos)
		if len(cloned.Calls) == 0 || len(cloned.Calls) > maxChain || !callsAllowedInCT(s.ct, cloned.Calls) {
			continue
		}
		for _, c := range cloned.Calls {
			c.Props = CallProps{}
			s.relocateCall(c)
		}
		return cloned.Calls, cloned.Calls[len(cloned.Calls)-1]
	}
	return nil, nil
}

func extractDonorChainProg(cand *Prog, matchPos int) *Prog {
	cloned := cand.Clone()
	for len(cloned.Calls) > matchPos+1 {
		cloned.RemoveCall(len(cloned.Calls) - 1)
	}
	donorMain := cloned.Calls[matchPos]
	relatedRes := make(map[*ResultArg]bool)
	ForeachArg(donorMain, func(arg Arg, _ *ArgCtx) {
		if a, ok := arg.(*ResultArg); ok && a.Res != nil {
			relatedRes[a.Res] = true
		}
	})
	for idx := matchPos - 1; idx >= 0; idx-- {
		c := cloned.Calls[idx]
		keep := false
		var upstream []*ResultArg
		ForeachArg(c, func(arg Arg, _ *ArgCtx) {
			a, ok := arg.(*ResultArg)
			if !ok {
				return
			}
			if relatedRes[a] || (a.Res != nil && relatedRes[a.Res]) {
				keep = true
			}
			if a.Res != nil && !relatedRes[a.Res] {
				upstream = append(upstream, a.Res)
			}
		})
		if !keep {
			cloned.RemoveCall(idx)
		} else {
			for _, res := range upstream {
				relatedRes[res] = true
			}
		}
	}
	return cloned
}

func applyStepModifications(r *randGen, s *state, c *Call, step TemplateStep, priorStepCalls []*Call) []*Call {
	if c.Meta.Attrs.KFuzzTest {
		tmp := r.genKFuzzTest
		r.genKFuzzTest = true
		defer func() {
			r.genKFuzzTest = tmp
		}()
	}
	var extraCalls []*Call
	if step.UseResourceFromStep >= 0 && step.UseResourceFromStep < len(priorStepCalls) {
		if srcCall := priorStepCalls[step.UseResourceFromStep]; srcCall != nil {
			wireCallResourcesFrom(r.target, c, srcCall, r)
		}
	}
	if stepSetsMapAnonymous(r.target, step) && step.UseResourceFromStep < 0 {
		clearMmapAnonFd(c)
	}
	if step.UseVmaFromStep >= 0 && step.UseVmaFromStep < len(priorStepCalls) {
		if vmaSrc := priorStepCalls[step.UseVmaFromStep]; vmaSrc != nil {
			wireCallVmaFrom(r.target, c, vmaSrc)
		}
	}
	if len(step.Fields) > 0 {
		extraCalls = append(extraCalls, stampFieldConstraints(r, s, c, step.Fields)...)
	}
	if step.Async {
		c.Props.Async = true
	}
	moreCalls, _ := r.patchConditionalFields(c, s)
	extraCalls = append(extraCalls, moreCalls...)
	if !callsAllowedInCT(s.ct, extraCalls) {
		extraCalls = slices.DeleteFunc(extraCalls, func(ec *Call) bool {
			if syscallAllowedInCT(s.ct, ec.Meta) {
				return false
			}
			detachCalls([]*Call{ec})
			return true
		})
	}
	r.target.assignSizesCall(c)
	_ = r.target.sanitize(c, true)
	return extraCalls
}

func wireCallResourcesFrom(target *Target, dst, src *Call, r *randGen) {
	if dst == nil || dst.Meta == nil || src == nil || src.Meta == nil {
		return
	}
	var produced, referenced []*ResultArg
	ForeachArg(src, func(arg Arg, _ *ArgCtx) {
		res, ok := arg.(*ResultArg)
		if !ok {
			return
		}
		// Respect ResultArg validation invariants: only non-DirIn ResultArgs of size <= 8
		// may be referenced by downstream ResultArgs.
		if res.Dir() != DirIn && res.Size() <= 8 && !slices.Contains(produced, res) {
			produced = append(produced, res)
		} else if res.Dir() == DirIn && res.Res != nil && res.Res.Dir() != DirIn &&
			res.Res.Size() <= 8 && !slices.Contains(referenced, res.Res) {
			// Also collect input resources consumed by src (e.g. fd_uffd passed to
			// ioctl$UFFDIO_REGISTER) so a later step (e.g. ioctl$UFFDIO_MOVE) can share it.
			referenced = append(referenced, res.Res)
		}
	})
	if len(produced) == 0 && len(referenced) == 0 {
		return
	}
	ForeachArg(dst, func(arg Arg, _ *ArgCtx) {
		consumer, ok := arg.(*ResultArg)
		if !ok || consumer == dst.Ret || consumer.Dir() == DirOut {
			return
		}
		dstType, ok := consumer.Type().(*ResourceType)
		if !ok || dstType.Desc == nil {
			return
		}
		compat := compatibleResources(dstType, produced)
		if len(compat) == 0 {
			compat = compatibleResources(dstType, referenced)
		}
		if len(compat) == 0 {
			return
		}
		chosen := compat[r.Intn(len(compat))]
		replaceResultArg(consumer, MakeResultArg(consumer.Type(), consumer.Dir(), chosen, 0))
	})
}

func compatibleResources(dstType *ResourceType, candidates []*ResultArg) []*ResultArg {
	var compat []*ResultArg
	for _, prod := range candidates {
		prodType, ok := prod.Type().(*ResourceType)
		if !ok || prodType.Desc == nil {
			continue
		}
		// Require precise compatibility so generic resources (e.g. plain "fd") are not
		// downcast into specialized consumers (e.g. fd_uffd, fd_loop_control), while
		// subtypes (e.g. fd_uffd -> fd for close/read/write) remain compatible.
		if isCompatibleResourceImpl(dstType.Desc.Kind, prodType.Desc.Kind, true) {
			compat = append(compat, prod)
		}
	}
	return compat
}

type vmaSpan struct {
	addr uint64
	size uint64
}

func extractCallVmaSpans(target *Target, c *Call) []vmaSpan {
	if target == nil || c == nil {
		return nil
	}
	ps := max(uint64(1024), target.PageSize)
	maxMem := target.NumPages * target.PageSize
	var spans []vmaSpan
	ForeachArg(c, func(arg Arg, _ *ArgCtx) {
		pa, ok := arg.(*PointerArg)
		if !ok || pa.IsSpecial() || pa.VmaSize == 0 || pa.Address%ps != 0 || pa.VmaSize%ps != 0 {
			return
		}
		if maxMem > 0 && (pa.Address >= maxMem || pa.Address+pa.VmaSize > maxMem) {
			return
		}
		if _, isVma := pa.Type().(*VmaType); isVma {
			spans = append(spans, vmaSpan{addr: pa.Address, size: pa.VmaSize})
		}
	})
	return spans
}

func collectDstVmaArgs(dst *Call) []*PointerArg {
	var out []*PointerArg
	ForeachArg(dst, func(arg Arg, _ *ArgCtx) {
		pa, ok := arg.(*PointerArg)
		if !ok || pa.Dir() == DirOut {
			return
		}
		if _, isVma := pa.Type().(*VmaType); isVma {
			out = append(out, pa)
		}
	})
	return out
}

func assignVmaSpan(target *Target, pa *PointerArg, chosen vmaSpan) bool {
	ps := max(uint64(1024), target.PageSize)
	vt, ok := pa.Type().(*VmaType)
	if !ok {
		return false
	}
	size := chosen.size
	pages := size / ps
	if vt.RangeBegin != 0 && pages < vt.RangeBegin {
		return false
	}
	if vt.RangeEnd != 0 && pages > vt.RangeEnd {
		size = vt.RangeEnd * ps
	}
	*pa = *MakeVmaPointerArg(pa.Type(), pa.Dir(), chosen.addr, size)
	return true
}

func wireCallVmaFrom(target *Target, dst, src *Call) {
	if target == nil || dst == nil || dst.Meta == nil || src == nil {
		return
	}
	spans := extractCallVmaSpans(target, src)
	if len(spans) == 0 {
		return
	}
	vmaArgs := collectDstVmaArgs(dst)
	if len(vmaArgs) == 0 {
		return
	}
	assignVmaSpan(target, vmaArgs[0], spans[0])
}

func stampFieldConstraints(r *randGen, s *state, c *Call, constraints []FieldConstraint) []*Call {
	extraCalls := applyUnionConstraintSwitches(r, s, c, constraints)
	applyValueConstraints(r, s, c, constraints)
	return extraCalls
}

type pendingUnionSwitch struct {
	uArg   *UnionArg
	uType  *UnionType
	optIdx int
	base   *PointerArg
}

func applyUnionConstraintSwitches(r *randGen, s *state, c *Call, constraints []FieldConstraint) []*Call {
	if len(constraints) == 0 {
		return nil
	}
	var extraCalls []*Call
	switched := make(map[*UnionArg]bool)
	maxIter := max(1, len(constraints)*2)
	for range maxIter {
		sw, ok := findNextUnionSwitch(c, constraints, switched)
		if !ok {
			break
		}
		switched[sw.uArg] = true
		baseSize := pointerBaseSize(sw.base)
		opt := sw.uType.Fields[sw.optIdx]
		newOpt, calls := r.generateArg(s, opt.Type, opt.Dir(sw.uArg.Dir()))
		for _, nc := range calls {
			s.analyze(nc)
		}
		extraCalls = append(extraCalls, calls...)
		replaceArg(sw.uArg, MakeUnionArg(sw.uType, sw.uArg.Dir(), newOpt, sw.optIdx))
		reallocBaseIfGrown(r, s, sw.base, baseSize)
	}
	return extraCalls
}

func collectPresentUnionBranches(c *Call, constraints []FieldConstraint) ([]bool, map[*UnionArg]bool) {
	alreadyPresent := make([]bool, len(constraints))
	locked := make(map[*UnionArg]bool)
	var markPresent func(arg Arg)
	markPresent = func(arg Arg) {
		switch a := arg.(type) {
		case *PointerArg:
			if a.Res != nil {
				markPresent(a.Res)
			}
		case *GroupArg:
			for _, inner := range a.Inner {
				markPresent(inner)
			}
		case *UnionArg:
			if uType, ok := a.Type().(*UnionType); ok && a.Index >= 0 && a.Index < len(uType.Fields) {
				curName := uType.Fields[a.Index].Name
				for ci, fc := range constraints {
					if fc.Field != "" && fc.Field == curName && !alreadyPresent[ci] {
						alreadyPresent[ci] = true
						locked[a] = true
						break
					}
				}
			}
			if a.Option != nil {
				markPresent(a.Option)
			}
		}
	}
	for _, arg := range c.Args {
		markPresent(arg)
	}
	return alreadyPresent, locked
}

func findNextUnionSwitch(c *Call, constraints []FieldConstraint,
	switched map[*UnionArg]bool) (pendingUnionSwitch, bool) {
	alreadyPresent, locked := collectPresentUnionBranches(c, constraints)
	var found pendingUnionSwitch
	hasFound := false
	var walk func(arg Arg, base *PointerArg)
	walk = func(arg Arg, base *PointerArg) {
		if hasFound || arg == nil {
			return
		}
		switch a := arg.(type) {
		case *PointerArg:
			if a.Res != nil {
				walk(a.Res, a)
			}
		case *GroupArg:
			for _, inner := range a.Inner {
				walk(inner, base)
			}
		case *UnionArg:
			if !switched[a] && !locked[a] {
				if optIdx, ok := matchUnionOption(a, constraints, alreadyPresent); ok {
					found = pendingUnionSwitch{
						uArg:   a,
						uType:  a.Type().(*UnionType),
						optIdx: optIdx,
						base:   base,
					}
					hasFound = true
					return
				}
			}
			if a.Option != nil {
				walk(a.Option, base)
			}
		}
	}
	for _, arg := range c.Args {
		walk(arg, nil)
	}
	return found, hasFound
}

func matchUnionOption(uArg *UnionArg, constraints []FieldConstraint, alreadyPresent []bool) (int, bool) {
	uType, ok := uArg.Type().(*UnionType)
	if !ok {
		return 0, false
	}
	// Prefer constraints whose union branch is not yet active anywhere in the call
	// (e.g. an array of nlattr unions with multiple distinct attribute constraints).
	for pass := range 2 {
		for ci, fc := range constraints {
			if fc.Field == "" || (pass == 0 && alreadyPresent[ci]) {
				continue
			}
			for optIdx, f := range uType.Fields {
				if f.Name == fc.Field && uArg.Index != optIdx {
					return optIdx, true
				}
			}
		}
	}
	return 0, false
}

type pendingDataUpdate struct {
	dArg *DataArg
	data []byte
	base *PointerArg
}

type siblingScope struct {
	args   []Arg
	fields []Field
}

func (sc siblingScope) find(name string) Arg {
	for i, f := range sc.fields {
		if f.Name == name && i < len(sc.args) {
			return sc.args[i]
		}
	}
	return nil
}

type valueStampCtx struct {
	r           *randGen
	s           *state
	constraints []FieldConstraint
	dataUpdates []pendingDataUpdate
}

func (vc *valueStampCtx) stampLeaf(arg Arg, fieldName, altName string, base *PointerArg, scope siblingScope) {
	if arg.Dir() == DirOut || (fieldName == "" && altName == "") {
		return
	}
	for _, fc := range vc.constraints {
		if fc.Field == "" || (fc.Field != fieldName && fc.Field != altName) {
			continue
		}
		switch a := arg.(type) {
		case *ConstArg:
			if lt, isLen := a.Type().(*LenType); isLen {
				if fc.HasInt && fc.IntVal > 0 && len(lt.Path) == 1 {
					if targetArg := scope.find(lt.Path[0]); targetArg != nil {
						vc.resizeLenTarget(targetArg, lt, fc.IntVal)
					}
				}
				continue
			}
			stampConstArg(vc.r, a, fc, base != nil)
		case *DataArg:
			if fc.StrVal == "" {
				continue
			}
			if t, ok := a.Type().(*BufferType); ok {
				if formatted, ok := formatBufferConstraint(t, fc.StrVal); ok {
					vc.recordDataUpdate(a, formatted, base, true)
				}
			}
		}
	}
}

func (vc *valueStampCtx) recordDataUpdate(dArg *DataArg, data []byte, base *PointerArg, fromStr bool) {
	for i := range vc.dataUpdates {
		if vc.dataUpdates[i].dArg != dArg {
			continue
		}
		if fromStr {
			// StrVal sets the content prefix while preserving an explicit LenType target length if larger.
			prev := vc.dataUpdates[i].data
			if len(prev) > len(data) {
				merged := make([]byte, len(prev))
				copy(merged, data)
				copy(merged[len(data):], prev[len(data):])
				data = merged
			}
			vc.dataUpdates[i].data = data
		} else {
			// LenType resizes around existing StrVal content instead of clobbering it.
			prev := vc.dataUpdates[i].data
			resized := make([]byte, len(data))
			copy(resized, prev)
			if len(prev) < len(resized) {
				copy(resized[len(prev):], data[len(prev):])
			}
			vc.dataUpdates[i].data = resized
		}
		if vc.dataUpdates[i].base == nil {
			vc.dataUpdates[i].base = base
		}
		return
	}
	vc.dataUpdates = append(vc.dataUpdates, pendingDataUpdate{
		dArg: dArg,
		data: data,
		base: base,
	})
}

func (vc *valueStampCtx) resizeLenTarget(targetArg Arg, lt *LenType, want uint64) {
	pa, isPtr := targetArg.(*PointerArg)
	if isPtr && pa.Dir() != DirOut {
		if vt, isVma := pa.Type().(*VmaType); isVma {
			resizeVmaForConstraint(vc.r, vc.s, pa, vt, want)
			return
		}
		if pa.Res == nil {
			return
		}
		targetArg = pa.Res
	}
	var ptrBase *PointerArg
	if isPtr {
		ptrBase = pa
	}
	switch tArg := targetArg.(type) {
	case *DataArg:
		vc.resizeDataArgForLen(tArg, ptrBase, lt, want)
	case *GroupArg:
		vc.resizeArrayArgForLen(tArg, ptrBase, want)
	}
}

func (vc *valueStampCtx) resizeDataArgForLen(tArg *DataArg, ptrBase *PointerArg, lt *LenType, want uint64) {
	if tArg.Dir() == DirOut {
		return
	}
	bt, ok := tArg.Type().(*BufferType)
	if !ok || !bt.Varlen() || bt.Kind == BufferFilename ||
		bt.Kind == BufferCompressed || bt.Kind == BufferText {
		return
	}
	if (bt.Kind == BufferString || bt.Kind == BufferGlob) && len(bt.Values) > 0 {
		return
	}
	wantBytes := min(want, maxBlobLen)
	if lt.BitSize > 8 {
		unit := lt.BitSize / 8
		if want >= maxBlobLen/unit {
			wantBytes = maxBlobLen
		} else {
			wantBytes = want * unit
		}
	}
	if bt.Kind == BufferBlobRange {
		wantBytes = max(wantBytes, bt.RangeBegin)
		if bt.RangeEnd > 0 {
			wantBytes = min(wantBytes, bt.RangeEnd)
		}
	}
	wantBytes = min(wantBytes, maxBlobLen)
	if wantBytes == 0 {
		return
	}
	cur := tArg.Data()
	resized := make([]byte, wantBytes)
	copy(resized, cur)
	for i := len(cur); i < len(resized); i++ {
		resized[i] = byte(vc.r.Intn(256))
	}
	vc.recordDataUpdate(tArg, resized, ptrBase, false)
}

func (vc *valueStampCtx) resizeArrayArgForLen(tArg *GroupArg, ptrBase *PointerArg, want uint64) {
	if tArg.Dir() == DirOut || vc.s == nil {
		return
	}
	at, ok := tArg.Type().(*ArrayType)
	if !ok || (at.Kind != ArrayRandLen && at.Kind != ArrayRangeLen) {
		return
	}
	wantElems := want
	if at.Kind == ArrayRangeLen {
		wantElems = max(wantElems, at.RangeBegin)
		if at.RangeEnd > 0 {
			wantElems = min(wantElems, at.RangeEnd)
		}
	}
	const maxArrayElems = 16
	wantElems = min(wantElems, maxArrayElems)
	cur := uint64(len(tArg.Inner))
	if wantElems < cur {
		for _, elem := range tArg.Inner[wantElems:] {
			removeArg(elem)
		}
		tArg.Inner = tArg.Inner[:wantElems]
		return
	}
	baseSize := pointerBaseSize(ptrBase)
	for i := cur; i < wantElems; i++ {
		elem, calls := vc.r.generateArg(vc.s, at.Elem, tArg.Dir())
		if len(calls) > 0 {
			detachCalls(calls)
			removeArg(elem)
			break
		}
		tArg.Inner = append(tArg.Inner, elem)
	}
	reallocBaseIfGrown(vc.r, vc.s, ptrBase, baseSize)
}

func resizeVmaForConstraint(r *randGen, s *state, pa *PointerArg, vt *VmaType, wantBytes uint64) {
	if s == nil || s.va == nil {
		return
	}
	ps := max(uint64(1024), r.target.PageSize)
	maxMem := r.target.NumPages * r.target.PageSize
	if maxMem == 0 || r.target.NumPages == 0 {
		return
	}
	maxPages := max(uint64(1), r.target.NumPages/2)
	var pages uint64
	if wantBytes >= maxPages*ps {
		pages = maxPages
	} else {
		pages = max(uint64(1), (wantBytes+ps-1)/ps)
	}
	if vt.RangeBegin != 0 {
		pages = max(pages, vt.RangeBegin)
	}
	if vt.RangeEnd != 0 {
		pages = min(pages, vt.RangeEnd)
	}
	pages = min(pages, r.target.NumPages)
	size := pages * ps
	const hugeAlign = uint64(2 << 20)
	wantHugeAlign := size >= hugeAlign && hugeAlign%ps == 0 && maxMem >= size

	// Preserve an existing well-aligned address when keeping or shrinking its size
	// (e.g. wired by UseVmaFromStep from an earlier mmap step).
	if !pa.IsSpecial() && pa.VmaSize >= size && pa.Address%ps == 0 && pa.Address+size <= maxMem &&
		(!wantHugeAlign || pa.Address%hugeAlign == 0) {
		if pa.VmaSize != size {
			*pa = *MakeVmaPointerArg(pa.Type(), pa.Dir(), pa.Address, size)
		}
		return
	}

	var addr uint64
	if wantHugeAlign {
		addr = allocAlignedVma(r, s, size, hugeAlign, ps, maxMem)
	} else {
		page := s.va.alloc(r, pages)
		addr = page * ps
	}
	*pa = *MakeVmaPointerArg(pa.Type(), pa.Dir(), addr, size)
	s.va.noteAlloc(addr/ps, pages)
}

// allocAlignedVma selects an align-aligned VMA slot of length size within [0, maxMem),
// preferring slots with the fewest already-allocated pages in s.va so consecutive
// 2MB THP allocations in the same template do not overlap.
func allocAlignedVma(r *randGen, s *state, size, align, ps, maxMem uint64) uint64 {
	var bestSlots []uint64
	bestUsed := ^uint64(0)
	pages := size / ps
	for slot := uint64(0); slot+size <= maxMem; slot += align {
		startPage := slot / ps
		var used uint64
		for p := startPage; p < startPage+pages; p++ {
			if _, ok := s.va.m[p]; ok {
				used++
			}
		}
		if used < bestUsed {
			bestUsed = used
			bestSlots = append(bestSlots[:0], slot)
		} else if used == bestUsed {
			bestSlots = append(bestSlots, slot)
		}
	}
	if len(bestSlots) == 0 {
		return s.va.alloc(r, pages) * ps
	}
	return bestSlots[r.Intn(len(bestSlots))]
}

func applyValueConstraints(r *randGen, s *state, c *Call, constraints []FieldConstraint) {
	vc := &valueStampCtx{
		r:           r,
		s:           s,
		constraints: constraints,
	}
	var walk func(arg Arg, fieldName, altName string, base *PointerArg, scope siblingScope)
	walk = func(arg Arg, fieldName, altName string, base *PointerArg, scope siblingScope) {
		if arg == nil {
			return
		}
		vc.stampLeaf(arg, fieldName, altName, base, scope)
		switch a := arg.(type) {
		case *PointerArg:
			if a.Res != nil {
				walk(a.Res, fieldName, altName, a, scope)
			}
		case *GroupArg:
			if st, ok := a.Type().(*StructType); ok {
				subScope := siblingScope{args: a.Inner, fields: st.Fields}
				for i, inner := range a.Inner {
					if i < len(st.Fields) {
						walk(inner, st.Fields[i].Name, "", base, subScope)
					}
				}
			} else {
				for _, inner := range a.Inner {
					walk(inner, fieldName, altName, base, scope)
				}
			}
		case *UnionArg:
			if a.Option != nil {
				optName := fieldName
				if ut, ok := a.Type().(*UnionType); ok && a.Index >= 0 && a.Index < len(ut.Fields) &&
					ut.Fields[a.Index].Name != "" {
					optName = ut.Fields[a.Index].Name
				}
				walk(a.Option, optName, fieldName, base, scope)
			}
		}
	}
	if c.Meta != nil {
		topScope := siblingScope{args: c.Args, fields: c.Meta.Args}
		for i, arg := range c.Args {
			name := ""
			if i < len(c.Meta.Args) {
				name = c.Meta.Args[i].Name
			}
			walk(arg, name, "", nil, topScope)
		}
	}
	for _, du := range vc.dataUpdates {
		baseSize := pointerBaseSize(du.base)
		du.dArg.SetData(du.data)
		reallocBaseIfGrown(r, s, du.base, baseSize)
	}
}

func stampConstArg(r *randGen, a *ConstArg, fc FieldConstraint, inPtr bool) {
	if !fc.HasInt && fc.MaskSet == 0 {
		return
	}
	v := fc.IntVal
	if !fc.HasInt {
		v = fc.MaskSet
	}
	switch t := a.Type().(type) {
	case *FlagsType:
		if fc.MaskSet != 0 && t.BitMask && r.nOutOf(3, 10) {
			a.Val = truncateToBitSize(a.Val|fc.MaskSet, t.TypeBitSize())
		} else {
			a.Val = truncateToBitSize(v, t.TypeBitSize())
		}
	case *IntType:
		a.Val = truncateToBitSize(v, t.TypeBitSize())
	case *ConstType:
		// Allow overriding non-pad constant fields inside pointed-to structs
		// (e.g. idVendor/idProduct in usb_device_descriptor), while keeping
		// top-level syscall discriminator constants (e.g. ioctl cmd) intact.
		if inPtr && !t.IsPad {
			a.Val = truncateToBitSize(v, t.TypeBitSize())
		}
	}
}

func pointerBaseSize(base *PointerArg) uint64 {
	if base != nil && base.Res != nil {
		return base.Res.Size()
	}
	return 0
}

func reallocBaseIfGrown(r *randGen, s *state, base *PointerArg, oldSize uint64) {
	if base != nil && base.Res != nil && oldSize < base.Res.Size() {
		newBase := r.allocAddr(s, base.Type(), base.Dir(), base.Res.Size(), base.Res)
		*base = *newBase
	}
}

func formatBufferConstraint(t *BufferType, str string) ([]byte, bool) {
	switch t.Kind {
	case BufferFilename:
		return formatFilenameConstraint(t, str)
	case BufferString, BufferGlob:
		return formatStringOrGlobConstraint(t, str)
	case BufferBlobRand, BufferBlobRange:
		return formatBlobConstraint(t, str)
	default:
		return nil, false
	}
}

func formatFilenameConstraint(t *BufferType, str string) ([]byte, bool) {
	clean := strings.TrimRight(str, "\x00")
	if escapingFilename(clean) {
		return nil, false
	}
	if !t.Varlen() {
		buf := make([]byte, t.Size())
		copy(buf, clean)
		if escapingFilename(string(buf)) {
			return nil, false
		}
		return buf, true
	}
	if len(clean) >= int(maxBlobLen) {
		clean = clean[:int(maxBlobLen)-1]
	}
	if escapingFilename(clean) {
		return nil, false
	}
	if !t.NoZ {
		clean += "\x00"
	}
	return []byte(clean), true
}

func formatStringOrGlobConstraint(t *BufferType, str string) ([]byte, bool) {
	if len(t.Values) > 0 {
		cleanStr := strings.TrimRight(str, "\x00")
		for _, v := range t.Values {
			if v == str || strings.TrimRight(v, "\x00") == cleanStr {
				return []byte(v), true
			}
		}
		return nil, false
	}
	if t.Kind == BufferGlob {
		return formatFilenameConstraint(t, str)
	}
	if !t.Varlen() {
		buf := make([]byte, t.Size())
		copy(buf, str)
		return buf, true
	}
	raw := str
	if len(raw) >= int(maxBlobLen) {
		raw = raw[:int(maxBlobLen)-1]
	}
	if !t.NoZ && !strings.HasSuffix(raw, "\x00") {
		raw += "\x00"
	}
	if len(raw) > int(maxBlobLen) {
		raw = raw[:int(maxBlobLen)]
	}
	return []byte(raw), true
}

func formatBlobConstraint(t *BufferType, str string) ([]byte, bool) {
	raw := decodeBlobEscapes(str)
	if len(raw) > int(maxBlobLen) {
		raw = raw[:int(maxBlobLen)]
	}
	if t.Kind == BufferBlobRange {
		if uint64(len(raw)) < t.RangeBegin {
			if t.RangeBegin > maxBlobLen {
				return nil, false
			}
			padded := make([]byte, t.RangeBegin)
			copy(padded, raw)
			raw = padded
		} else if t.RangeEnd > 0 && uint64(len(raw)) > t.RangeEnd {
			raw = raw[:t.RangeEnd]
		}
	}
	if !t.Varlen() {
		buf := make([]byte, t.Size())
		copy(buf, raw)
		return buf, true
	}
	return raw, true
}

// decodeBlobEscapes decodes C-style escapes (\xHH, \n, \r, \t, \0, \\) in blob strings
// (JSON has no \x escape, and models sometimes emit literal "\\n" for text-protocol writes).
func decodeBlobEscapes(str string) []byte {
	if !strings.ContainsRune(str, '\\') {
		return []byte(str)
	}
	out := make([]byte, 0, len(str))
	for i := 0; i < len(str); {
		if str[i] == '\\' && i+1 < len(str) {
			switch str[i+1] {
			case 'x':
				if i+3 < len(str) {
					hi, okHi := fromHexDigit(str[i+2])
					lo, okLo := fromHexDigit(str[i+3])
					if okHi && okLo {
						out = append(out, hi<<4|lo)
						i += 4
						continue
					}
				}
			case '0':
				out = append(out, 0)
				i += 2
				continue
			case 'n':
				out = append(out, '\n')
				i += 2
				continue
			case 'r':
				out = append(out, '\r')
				i += 2
				continue
			case 't':
				out = append(out, '\t')
				i += 2
				continue
			case '\\':
				out = append(out, '\\')
				i += 2
				continue
			}
		}
		out = append(out, str[i])
		i++
	}
	return out
}

func fromHexDigit(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}
