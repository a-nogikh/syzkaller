// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package fuzzing

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/aflow/action/kernel"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/aflow/tool/codesearcher"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

const (
	maxGuidanceTemplates    = 6
	maxGuidanceSteps        = 6
	maxSyscallSearchHits    = 80
	maxDescribeStructDepth  = 5
	maxDescribeBytesPerCall = 3500
	maxDescribeTotalBytes   = 14000
)

type patchGuidanceValidateState struct {
	TargetArch       string
	EnabledSyscalls  []string
	PreviousGuidance string
}

func init() {
	aflow.Register[ai.PatchGuidanceArgs, ai.PatchGuidanceResult](
		ai.WorkflowPatchGuidance,
		"generate lightweight dynamic syscall templates and mutation hints for patch fuzzing",
		&aflow.Flow{
			Root: &aflow.LLMAgent{
				Name:                "patch-guidance",
				Model:               aflow.CoreModel,
				MaxIterations:       12,
				AllowPartialResults: true,
				Outputs: aflow.ValidatedLLMOutputs(
					func(ctx *aflow.Context, state patchGuidanceValidateState,
						out ai.PatchGuidanceResult) (ai.PatchGuidanceResult, error) {
						prev := strings.TrimSpace(state.PreviousGuidance)
						if out.KeepExisting && (prev == "" || strings.HasPrefix(prev, "(initial check-in")) {
							return out, aflow.BadCallError(
								"KeepExisting=true is only allowed on follow-up check-ins when active guidance exists")
						}
						target, enabled, err := resolveTargetAndEnabled(state.TargetArch, state.EnabledSyscalls)
						if err != nil {
							return out, err
						}
						if _, err := CompilePatchGuidance(target, enabled, out); err != nil {
							return out, err
						}
						return out, nil
					},
				),
				Tools: aflow.Tools(
					toolReadSource,
					toolGrepFiles,
					codesearcher.ToolDirIndex,
					kernel.ToolConfigGrep,
					toolSearchEnabledSyscalls,
					toolDescribeEnabledSyscall,
				),
				Instruction: patchGuidanceInstruction,
				Prompt:      patchGuidancePrompt,
			},
		},
	)
}

type syscallToolState struct {
	TargetArch      string
	EnabledSyscalls []string
}

type searchSyscallsArgs struct {
	Pattern string `jsonschema:"Case-insensitive regexp over enabled syscall names and types."`
}

type searchSyscallsResult struct {
	Matches string `jsonschema:"Compact signatures of matching enabled syscalls."`
}

var toolSearchEnabledSyscalls = aflow.NewFuncTool("search-enabled-syscalls", searchEnabledSyscalls, `
Searches syzkaller syscalls that are ENABLED in this fuzzing VM by regex over syscall names,
argument names, and resource/struct types (e.g. 'em28xx|usb_connect', 'l2cap', 'madvise|mprotect',
'ocfs2|mount_image', 'nl80211'). Batch multiple terms with '|' in one call.
Returns compact 1-line signatures. Use describe-enabled-syscall to inspect exact field names and flags.
`)

func searchEnabledSyscalls(ctx *aflow.Context, state syscallToolState,
	args searchSyscallsArgs) (searchSyscallsResult, error) {
	pat := strings.TrimSpace(args.Pattern)
	if pat == "" {
		return searchSyscallsResult{}, aflow.BadCallError("Pattern must not be empty")
	}
	re, err := regexp.Compile("(?i)" + pat)
	if err != nil {
		return searchSyscallsResult{}, aflow.BadCallError("invalid regexp %q: %v", pat, err)
	}
	target, enabled, err := resolveTargetAndEnabled(state.TargetArch, state.EnabledSyscalls)
	if err != nil {
		return searchSyscallsResult{}, err
	}

	var calls []*prog.Syscall
	for c := range enabled {
		calls = append(calls, c)
	}
	slices.SortFunc(calls, func(a, b *prog.Syscall) int {
		return cmp.Compare(a.Name, b.Name)
	})

	var sb strings.Builder
	matched := 0
	for _, c := range calls {
		sig := formatCompactSignature(c)
		if !re.MatchString(c.Name) && !re.MatchString(sig) {
			continue
		}
		matched++
		if matched <= maxSyscallSearchHits {
			sb.WriteString(sig)
			sb.WriteByte('\n')
		}
	}
	if matched == 0 {
		return searchSyscallsResult{
			Matches: fmt.Sprintf("No enabled syscalls matched %q.\n", pat),
		}, nil
	}
	if matched > maxSyscallSearchHits {
		fmt.Fprintf(&sb, "... (%d total matches, refine Pattern to narrow down)\n", matched)
	}
	_ = target
	return searchSyscallsResult{Matches: sb.String()}, nil
}

type describeSyscallArgs struct {
	Syscall  string   `jsonschema:"Single enabled syscall name (optional if Syscalls is set)." json:",omitempty"`
	Syscalls []string `jsonschema:"Batch of up to 12 exact enabled syscall names." json:",omitempty"`
}

type describeSyscallResult struct {
	Description string `jsonschema:"Argument tree, valid Field names, resource kinds, and symbolic flag constants."`
}

var toolDescribeEnabledSyscall = aflow.NewFuncTool("describe-enabled-syscall", describeEnabledSyscall, `
Expands one or more enabled syzkaller syscalls' argument and struct/union trees (up to depth 5), showing
exact Field names accepted in PatchGuidanceField.Field, resource types, and symbolic flag constants.
Batch multiple syscalls in one call using Syscalls: ['mmap', 'madvise', 'mremap']!
`)

func describeEnabledSyscall(ctx *aflow.Context, state syscallToolState,
	args describeSyscallArgs) (describeSyscallResult, error) {
	var names []string
	if n := strings.TrimSpace(args.Syscall); n != "" {
		names = append(names, n)
	}
	for _, n := range args.Syscalls {
		if n = strings.TrimSpace(n); n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return describeSyscallResult{}, aflow.BadCallError("Syscall or Syscalls must not be empty")
	}
	const maxBatch = 12
	if len(names) > maxBatch {
		names = names[:maxBatch]
	}
	target, enabled, err := resolveTargetAndEnabled(state.TargetArch, state.EnabledSyscalls)
	if err != nil {
		return describeSyscallResult{}, err
	}
	var sb strings.Builder
	for i, name := range names {
		meta := target.SyscallMap[name]
		if meta == nil || !enabled[meta] {
			suggestions := suggestEnabledSyscalls(enabled, name, 10)
			if len(suggestions) > 0 {
				return describeSyscallResult{}, aflow.BadCallError(
					"syscall %q is not an enabled syscall; closest enabled syscalls: %s",
					name, strings.Join(suggestions, ", "))
			}
			return describeSyscallResult{}, aflow.BadCallError(
				"syscall %q is not enabled; use search-enabled-syscalls to find enabled syscalls", name)
		}
		if i > 0 {
			sb.WriteString("\n---\n")
		}
		if sb.Len() >= maxDescribeTotalBytes {
			fmt.Fprintf(&sb, "... (%d more syscalls omitted due to output budget; describe fewer per call)\n",
				len(names)-i)
			break
		}
		var callSB strings.Builder
		fmt.Fprintf(&callSB, "Syscall: %s\nSignature: %s\n", meta.Name, formatCompactSignature(meta))
		if meta.Attrs.NoGenerate {
			callSB.WriteString("Note: [no_generate] (fuzzer borrows existing corpus seeds for this call when available)\n")
		}
		callSB.WriteString("Arguments & nested fields:\n")
		visited := make(map[prog.Type]bool)
		truncated := false
		for _, f := range meta.Args {
			if callSB.Len() >= maxDescribeBytesPerCall {
				truncated = true
				break
			}
			describeField(&callSB, target, f, prog.DirIn, 1, visited, &truncated)
		}
		if truncated {
			callSB.WriteString("  ... (nested fields truncated for brevity)\n")
		}
		if meta.Ret != nil {
			fmt.Fprintf(&callSB, "Return: %s\n", conciseTypeSummary(target, meta.Ret))
		}
		sb.WriteString(callSB.String())
	}
	return describeSyscallResult{Description: sb.String()}, nil
}

func describeField(sb *strings.Builder, target *prog.Target, f prog.Field, parentDir prog.Dir,
	depth int, visited map[prog.Type]bool, truncated *bool) {
	if sb.Len() >= maxDescribeBytesPerCall {
		*truncated = true
		return
	}
	indent := strings.Repeat("  ", depth)
	dir := f.Dir(parentDir)
	fmt.Fprintf(sb, "%s- %s (%s): %s\n", indent, f.Name, dir, conciseTypeSummary(target, f.Type))
	if depth >= maxDescribeStructDepth {
		return
	}
	unwrapAndDescribeNested(sb, target, f.Type, dir, depth+1, visited, truncated)
}

func unwrapAndDescribeNested(sb *strings.Builder, target *prog.Target, t prog.Type, dir prog.Dir,
	depth int, visited map[prog.Type]bool, truncated *bool) {
	if t == nil || depth > maxDescribeStructDepth || sb.Len() >= maxDescribeBytesPerCall {
		if sb.Len() >= maxDescribeBytesPerCall {
			*truncated = true
		}
		return
	}
	switch typ := t.(type) {
	case *prog.PtrType:
		unwrapAndDescribeNested(sb, target, typ.Elem, typ.ElemDir, depth, visited, truncated)
	case *prog.ArrayType:
		unwrapAndDescribeNested(sb, target, typ.Elem, dir, depth, visited, truncated)
	case *prog.StructType:
		if visited[typ] {
			return
		}
		visited[typ] = true
		defer delete(visited, typ)
		for _, sf := range typ.Fields {
			if sb.Len() >= maxDescribeBytesPerCall {
				*truncated = true
				return
			}
			if _, isPad := sf.Type.(*prog.ConstType); isPad && sf.Name == "pad" {
				continue
			}
			describeField(sb, target, sf, dir, depth, visited, truncated)
		}
	case *prog.UnionType:
		if visited[typ] {
			return
		}
		visited[typ] = true
		defer delete(visited, typ)
		indent := strings.Repeat("  ", depth)
		limit := min(len(typ.Fields), 20)
		for i := range limit {
			if sb.Len() >= maxDescribeBytesPerCall {
				*truncated = true
				return
			}
			uf := typ.Fields[i]
			fmt.Fprintf(sb, "%s* branch %s: %s\n", indent, uf.Name, conciseTypeSummary(target, uf.Type))
			if depth+1 <= maxDescribeStructDepth {
				unwrapAndDescribeNested(sb, target, uf.Type, uf.Dir(dir), depth+1, visited, truncated)
			}
		}
		if len(typ.Fields) > limit {
			fmt.Fprintf(sb, "%s* ... (%d more union branches)\n", indent, len(typ.Fields)-limit)
		}
	}
}

func conciseTypeSummary(target *prog.Target, t prog.Type) string {
	switch typ := t.(type) {
	case *prog.ResourceType:
		return fmt.Sprintf("resource[%s] (kinds: %s)", typ.Desc.Name, strings.Join(typ.Desc.Kind, "/"))
	case *prog.ConstType:
		return fmt.Sprintf("fixed const = 0x%x (selected by syscall specialization)", typ.Val)
	case *prog.FlagsType:
		kind := "enum"
		if typ.BitMask {
			kind = "bitmask"
		}
		if names := target.FlagsMap[typ.Name()]; len(names) > 0 {
			shown := names
			suffix := ""
			if len(shown) > 20 {
				shown = shown[:20]
				suffix = ", ..."
			}
			return fmt.Sprintf("flags[%s, %s]: %s%s", typ.Name(), kind, strings.Join(shown, " | "), suffix)
		}
		var vals []string
		for i := range min(len(typ.Vals), 12) {
			vals = append(vals, fmt.Sprintf("0x%x", typ.Vals[i]))
		}
		return fmt.Sprintf("flags[%s, %s]: %s", typ.Name(), kind, strings.Join(vals, ", "))
	case *prog.IntType:
		if typ.Kind == prog.IntRange {
			return fmt.Sprintf("int%d[0x%x:0x%x]", typ.TypeBitSize(), typ.RangeBegin, typ.RangeEnd)
		}
		return fmt.Sprintf("int%d", typ.TypeBitSize())
	case *prog.VmaType:
		return "vma"
	case *prog.LenType:
		return fmt.Sprintf("len[%s] (auto-sized; ConstExpr resizes VMA)", strings.Join(typ.Path, "."))
	case *prog.BufferType:
		switch typ.Kind {
		case prog.BufferFilename:
			return "filename (relative sandbox path, e.g. './file0')"
		case prog.BufferString, prog.BufferGlob:
			if len(typ.Values) > 0 {
				shown := make([]string, 0, min(len(typ.Values), 10))
				for i := range min(len(typ.Values), 10) {
					shown = append(shown, fmt.Sprintf("%q", strings.TrimRight(typ.Values[i], "\x00")))
				}
				return fmt.Sprintf("string[%s]", strings.Join(shown, ", "))
			}
			return "string"
		default:
			return fmt.Sprintf("buffer (%s)", typ.Name())
		}
	case *prog.PtrType:
		return fmt.Sprintf("ptr[%s, %s]", typ.ElemDir, conciseTypeSummary(target, typ.Elem))
	case *prog.ArrayType:
		return fmt.Sprintf("array[%s]", conciseTypeSummary(target, typ.Elem))
	case *prog.StructType:
		return fmt.Sprintf("struct %s", typ.Name())
	case *prog.UnionType:
		return fmt.Sprintf("union %s (%d branches)", typ.Name(), len(typ.Fields))
	default:
		return t.Name()
	}
}

func formatCompactSignature(c *prog.Syscall) string {
	var args []string
	for _, a := range c.Args {
		args = append(args, fmt.Sprintf("%s: %s", a.Name, a.Type.Name()))
	}
	ret := ""
	if c.Ret != nil {
		ret = " -> " + c.Ret.Name()
	}
	tag := ""
	if c.Attrs.NoGenerate {
		tag = " [no_generate]"
	}
	return fmt.Sprintf("%s(%s)%s%s", c.Name, strings.Join(args, ", "), ret, tag)
}

func resolveTargetAndEnabled(arch string, enabledNames []string) (*prog.Target, map[*prog.Syscall]bool, error) {
	if arch == "" {
		arch = "amd64"
	}
	target, err := prog.GetTarget("linux", arch)
	if err != nil {
		return nil, nil, err
	}
	enabled := make(map[*prog.Syscall]bool)
	if len(enabledNames) > 0 {
		for _, name := range enabledNames {
			if c := target.SyscallMap[name]; c != nil && !c.Attrs.Disabled {
				enabled[c] = true
			}
		}
	} else {
		for _, c := range target.Syscalls {
			if !c.Attrs.Disabled {
				enabled[c] = true
			}
		}
	}
	if len(enabled) == 0 {
		return nil, nil, fmt.Errorf("no enabled syscalls for linux/%s", arch)
	}
	return target, enabled, nil
}

func suggestEnabledSyscalls(enabled map[*prog.Syscall]bool, query string, maxOut int) []string {
	base, _, _ := strings.Cut(query, "$")
	lower := strings.ToLower(base)
	var exactPrefix, substr []string
	for c := range enabled {
		if c.CallName == base || strings.HasPrefix(c.Name, base+"$") {
			exactPrefix = append(exactPrefix, c.Name)
		} else if lower != "" && strings.Contains(strings.ToLower(c.Name), lower) {
			substr = append(substr, c.Name)
		}
	}
	slices.Sort(exactPrefix)
	slices.Sort(substr)
	out := slices.Concat(exactPrefix, substr)
	if len(out) > maxOut {
		out = out[:maxOut]
	}
	return out
}

const maxCompileErrors = 12

// CompilePatchGuidance validates an LLM PatchGuidanceResult against target and enabled
// syscalls and compiles it into an engine-ready *prog.PatchGuidance.
// Validation failures collect all errors across templates and return a single aflow.BadCallError
// so the agent can self-correct in one turn.
func CompilePatchGuidance(target *prog.Target, enabled map[*prog.Syscall]bool,
	res ai.PatchGuidanceResult) (*prog.PatchGuidance, error) {
	if strings.TrimSpace(res.Reasoning) == "" {
		return nil, aflow.BadCallError("Reasoning must not be empty")
	}
	if res.KeepExisting {
		if len(res.Templates) > 0 {
			return nil, aflow.BadCallError("KeepExisting=true must not include Templates")
		}
		return nil, nil
	}
	if len(res.Templates) > maxGuidanceTemplates {
		return nil, aflow.BadCallError("at most %d Templates are allowed (got %d)",
			maxGuidanceTemplates, len(res.Templates))
	}
	if len(res.Templates) == 0 {
		return nil, aflow.BadCallError("provide at least one Template (or set KeepExisting=true)")
	}

	out := &prog.PatchGuidance{}
	seenIDs := make(map[string]bool)
	var errs []string
	omittedErrs := 0
	for tIdx, tmpl := range res.Templates {
		ct, tmplErrs := compileTemplate(target, enabled, tIdx, tmpl, seenIDs)
		if len(tmplErrs) > 0 {
			if len(errs) < maxCompileErrors {
				keep := min(len(tmplErrs), maxCompileErrors-len(errs))
				errs = append(errs, tmplErrs[:keep]...)
				omittedErrs += len(tmplErrs) - keep
			} else {
				omittedErrs += len(tmplErrs)
			}
			continue
		}
		out.Templates = append(out.Templates, ct)
	}
	if omittedErrs > 0 {
		errs = append(errs, fmt.Sprintf("... (%d more validation errors omitted)", omittedErrs))
	}
	if len(errs) == 1 {
		return nil, aflow.BadCallError("%s", errs[0])
	}
	if len(errs) > 1 {
		return nil, aflow.BadCallError("multiple validation errors (%d):\n- %s",
			len(errs), strings.Join(errs, "\n- "))
	}
	return out, nil
}

func compileTemplate(target *prog.Target, enabled map[*prog.Syscall]bool, tIdx int,
	tmpl ai.PatchGuidanceTemplate, seenIDs map[string]bool) (*prog.CallTemplate, []string) {
	id := strings.TrimSpace(tmpl.ID)
	if id == "" {
		id = fmt.Sprintf("tmpl-%d", tIdx+1)
	}
	var errs []string
	if seenIDs[id] {
		errs = append(errs, fmt.Sprintf("duplicate template ID %q", id))
	}
	seenIDs[id] = true
	if len(tmpl.Steps) == 0 || len(tmpl.Steps) > maxGuidanceSteps {
		errs = append(errs, fmt.Sprintf("template %q must have between 1 and %d Steps (got %d)",
			id, maxGuidanceSteps, len(tmpl.Steps)))
		return nil, errs
	}
	ct := &prog.CallTemplate{
		ID:     id,
		Intent: strings.TrimSpace(tmpl.Intent),
		Steps:  make([]prog.TemplateStep, 0, len(tmpl.Steps)),
	}
	for sIdx, st := range tmpl.Steps {
		step, stepErrs := compileTemplateStep(target, enabled, id, sIdx, st)
		if len(stepErrs) > 0 {
			errs = append(errs, stepErrs...)
			continue
		}
		ct.Steps = append(ct.Steps, step)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return ct, nil
}

func compileTemplateStep(target *prog.Target, enabled map[*prog.Syscall]bool,
	id string, sIdx int, st ai.PatchGuidanceStep) (prog.TemplateStep, []string) {
	var errs []string
	if st.UseResourceFromStep < -1 || st.UseResourceFromStep >= sIdx {
		errs = append(errs, fmt.Sprintf(
			"template %q step %d: UseResourceFromStep=%d must be -1 or in [0, %d)",
			id, sIdx, st.UseResourceFromStep, sIdx))
	}
	if st.UseVmaFromStep < -1 || st.UseVmaFromStep >= sIdx {
		errs = append(errs, fmt.Sprintf(
			"template %q step %d: UseVmaFromStep=%d must be -1 or in [0, %d)",
			id, sIdx, st.UseVmaFromStep, sIdx))
	}
	meta := target.SyscallMap[strings.TrimSpace(st.Syscall)]
	if meta == nil || !enabled[meta] {
		sug := suggestEnabledSyscalls(enabled, st.Syscall, 8)
		errs = append(errs, fmt.Sprintf(
			"template %q step %d: syscall %q is not enabled (suggestions: %s)",
			id, sIdx, st.Syscall, strings.Join(sug, ", ")))
		return prog.TemplateStep{}, errs
	}
	fields, fieldErrs := compileStepFields(target, meta, id, sIdx, st.Fields)
	if len(fieldErrs) > 0 {
		errs = append(errs, fieldErrs...)
	}
	if len(errs) > 0 {
		return prog.TemplateStep{}, errs
	}
	return prog.TemplateStep{
		Syscall:             meta,
		Fields:              fields,
		UseResourceFromStep: st.UseResourceFromStep,
		UseVmaFromStep:      st.UseVmaFromStep,
		Async:               st.Async,
	}, nil
}

func trimConstQuotes(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func compileStepFields(target *prog.Target, meta *prog.Syscall, id string, sIdx int,
	in []ai.PatchGuidanceField) ([]prog.FieldConstraint, []string) {
	var fields []prog.FieldConstraint
	var errs []string
	for _, fc := range in {
		compiled, errMsg := compileSingleField(target, meta, id, sIdx, fc)
		if errMsg != "" {
			errs = append(errs, errMsg)
			continue
		}
		fields = append(fields, compiled)
	}
	return fields, errs
}

func compileSingleField(target *prog.Target, meta *prog.Syscall, id string, sIdx int,
	fc ai.PatchGuidanceField) (prog.FieldConstraint, string) {
	fName := strings.TrimSpace(fc.Field)
	if !prog.SyscallHasField(meta, fName) {
		return prog.FieldConstraint{}, formatUnknownFieldError(meta, id, sIdx, fName)
	}
	rawConst := strings.TrimSpace(fc.ConstExpr)
	constExpr, strVal, isFilenameOnly, hasBuffer := normalizeFieldValues(meta, fName, rawConst, fc.StrVal)

	if constExpr == "" && strVal == "" && !syscallHasUnionBranch(meta, fName) {
		return prog.FieldConstraint{}, fmt.Sprintf(
			"template %q step %d (%s) field %q: set ConstExpr or StrVal (unless selecting a union branch)",
			id, sIdx, meta.Name, fName)
	}
	if strVal != "" && !hasBuffer {
		return prog.FieldConstraint{}, fmt.Sprintf(
			"template %q step %d (%s) field %q: StrVal is only supported on string/buffer fields; "+
				"use ConstExpr for integers/flags or pass a union branch name as Field",
			id, sIdx, meta.Name, fName)
	}
	if strVal != "" && isFilenameOnly &&
		(strings.HasPrefix(strVal, "/") || strings.Contains(strVal, "..")) {
		return prog.FieldConstraint{}, fmt.Sprintf(
			"template %q step %d (%s) field %q: plain filename fields reject absolute/escaping paths like %q; "+
				"use search-enabled-syscalls to find a specialized variant (e.g. openat$sysctl, openat$sysfs, syz_open_procfs)",
			id, sIdx, meta.Name, fName, strVal)
	}
	compiled := prog.FieldConstraint{
		Field:  fName,
		StrVal: strVal,
	}
	if constExpr != "" {
		val, isOr, err := prog.ResolveConstExpr(target, constExpr)
		if err != nil {
			// Models often specify a union branch name in ConstExpr on the enclosing field
			// (e.g. Field="addr", ConstExpr="loopback"); promote to union branch selection.
			if strVal == "" && fieldContainsUnionBranch(meta, fName, constExpr) {
				return prog.FieldConstraint{Field: constExpr}, ""
			}
			return prog.FieldConstraint{}, formatConstExprError(meta, id, sIdx, fName, rawConst, constExpr, err)
		}
		compiled.IntVal = val
		compiled.HasInt = true
		if isOr || fc.Bitmask {
			compiled.MaskSet = val
		}
	}
	return compiled, ""
}

func normalizeFieldValues(meta *prog.Syscall, fName, rawConst, strVal string) (
	constExpr, outStr string, isFilenameOnly, hasBuffer bool) {
	constExpr = trimConstQuotes(rawConst)
	outStr = strVal
	sawFilename, sawOtherBuffer, sawNonBuffer := fieldKindSummary(meta, fName)
	isFilenameOnly = sawFilename && !sawOtherBuffer
	hasBuffer = sawFilename || sawOtherBuffer
	isBufferOnly := hasBuffer && !sawNonBuffer

	// Ignore redundant ConstExpr when StrVal is already provided and ConstExpr is either
	// identical (e.g. ConstExpr="\"lo\"", StrVal="lo") or the field is strictly a buffer/string.
	if outStr != "" && constExpr != "" && (constExpr == outStr || isBufferOnly) {
		constExpr = ""
	}
	// If the model placed a string literal in ConstExpr on a buffer/string-only field
	// (e.g. ifr_ifrn="\"lo\"" or openat file="\"/dev/foo\""), promote it to StrVal so it
	// either compiles cleanly or hits the sandbox-filename check on the first try.
	if outStr == "" && constExpr != "" && isBufferOnly {
		outStr = constExpr
		constExpr = ""
	}
	return constExpr, outStr, isFilenameOnly, hasBuffer
}

func formatUnknownFieldError(meta *prog.Syscall, id string, sIdx int, fName string) string {
	if strings.Contains(fName, ".") {
		parts := strings.Split(fName, ".")
		leaf := strings.TrimSpace(parts[len(parts)-1])
		if prog.SyscallHasField(meta, leaf) {
			var branches []string
			for _, p := range parts[:len(parts)-1] {
				if p = strings.TrimSpace(p); syscallHasUnionBranch(meta, p) {
					branches = append(branches, fmt.Sprintf("%q", p))
				}
			}
			if len(branches) > 0 {
				return fmt.Sprintf(
					"template %q step %d (%s): dotted field path %q is not supported; pass leaf field name %q directly "+
						"and select union branch(es) %s as separate Fields with empty ConstExpr",
					id, sIdx, meta.Name, fName, leaf, strings.Join(branches, ", "))
			}
			return fmt.Sprintf(
				"template %q step %d (%s): dotted field path %q is not supported; pass leaf field name %q directly",
				id, sIdx, meta.Name, fName, leaf)
		}
	}
	validFields := prioritizeSimilarFields(prog.SyscallFieldNames(meta, maxDescribeStructDepth), fName, 30)
	return fmt.Sprintf(
		"template %q step %d (%s): unknown field %q; valid fields include: %s",
		id, sIdx, meta.Name, fName, strings.Join(validFields, ", "))
}

func prioritizeSimilarFields(all []string, query string, maxOut int) []string {
	if len(all) <= maxOut {
		return all
	}
	qLower := strings.ToLower(query)
	var tokens []string
	for _, part := range strings.FieldsFunc(qLower, func(r rune) bool {
		return r == '_' || r == '.' || r == '/' || r == '$'
	}) {
		if len(part) >= 2 {
			tokens = append(tokens, part)
			if len(part) >= 4 {
				tokens = append(tokens, part[:3])
			}
		}
	}
	var matched, rest []string
	for _, name := range all {
		lower := strings.ToLower(name)
		hit := strings.Contains(lower, qLower)
		if !hit {
			for _, tok := range tokens {
				if strings.Contains(lower, tok) {
					hit = true
					break
				}
			}
		}
		if hit {
			matched = append(matched, name)
		} else {
			rest = append(rest, name)
		}
	}
	out := slices.Concat(matched, rest)
	if len(out) > maxOut {
		out = out[:maxOut]
	}
	return out
}

func formatConstExprError(meta *prog.Syscall, id string, sIdx int,
	fName, rawConst, constExpr string, err error) string {
	if syscallHasUnionBranch(meta, constExpr) {
		return fmt.Sprintf(
			"template %q step %d (%s) field %q: %v "+
				"(%q is a union branch; pass Field=%q with empty ConstExpr to select it)",
			id, sIdx, meta.Name, fName, err, constExpr, constExpr)
	}
	if len(rawConst) >= 2 && (rawConst[0] == '"' || rawConst[0] == '\'') {
		return fmt.Sprintf(
			"template %q step %d (%s) field %q: %v (use StrVal for string/buffer fields; "+
				"check describe-enabled-syscall or pass hex literal for integers)",
			id, sIdx, meta.Name, fName, err)
	}
	return fmt.Sprintf(
		"template %q step %d (%s) field %q: %v (check describe-enabled-syscall or pass hex literal)",
		id, sIdx, meta.Name, fName, err)
}

func fieldKindSummary(meta *prog.Syscall, fieldName string) (sawFilename, sawOtherBuffer, sawNonBuffer bool) {
	if meta == nil || fieldName == "" {
		return false, false, false
	}
	visited := make(map[prog.Type]bool)
	var inspectType func(t prog.Type)
	inspectType = func(t prog.Type) {
		if t == nil {
			return
		}
		switch typ := t.(type) {
		case *prog.PtrType:
			inspectType(typ.Elem)
		case *prog.ArrayType:
			inspectType(typ.Elem)
		case *prog.BufferType:
			if typ.Kind == prog.BufferFilename {
				sawFilename = true
			} else {
				sawOtherBuffer = true
			}
		default:
			sawNonBuffer = true
		}
	}
	var walk func(t prog.Type)
	walk = func(t prog.Type) {
		if t == nil || visited[t] {
			return
		}
		visited[t] = true
		switch typ := t.(type) {
		case *prog.PtrType:
			walk(typ.Elem)
		case *prog.ArrayType:
			walk(typ.Elem)
		case *prog.StructType:
			for _, f := range typ.Fields {
				if f.Name == fieldName {
					inspectType(f.Type)
				}
				walk(f.Type)
			}
		case *prog.UnionType:
			for _, f := range typ.Fields {
				if f.Name == fieldName {
					inspectType(f.Type)
				}
				walk(f.Type)
			}
		}
	}
	for _, f := range meta.Args {
		if f.Name == fieldName {
			inspectType(f.Type)
		}
		walk(f.Type)
	}
	return sawFilename, sawOtherBuffer, sawNonBuffer
}

func fieldContainsUnionBranch(meta *prog.Syscall, fieldName, branchName string) bool {
	if meta == nil || fieldName == "" || branchName == "" {
		return false
	}
	visited := make(map[prog.Type]bool)
	var walk func(t prog.Type) bool
	walk = func(t prog.Type) bool {
		if t == nil || visited[t] {
			return false
		}
		visited[t] = true
		switch typ := t.(type) {
		case *prog.PtrType:
			return walk(typ.Elem)
		case *prog.ArrayType:
			return walk(typ.Elem)
		case *prog.StructType:
			for _, f := range typ.Fields {
				if f.Name == fieldName && typeHasUnionBranch(f.Type, branchName) {
					return true
				}
				if walk(f.Type) {
					return true
				}
			}
		case *prog.UnionType:
			for _, f := range typ.Fields {
				if f.Name == fieldName && typeHasUnionBranch(f.Type, branchName) {
					return true
				}
				if walk(f.Type) {
					return true
				}
			}
		}
		return false
	}
	for _, f := range meta.Args {
		if f.Name == fieldName && typeHasUnionBranch(f.Type, branchName) {
			return true
		}
		if walk(f.Type) {
			return true
		}
	}
	return false
}

func typeHasUnionBranch(root prog.Type, branchName string) bool {
	visited := make(map[prog.Type]bool)
	var walk func(t prog.Type) bool
	walk = func(t prog.Type) bool {
		if t == nil || visited[t] {
			return false
		}
		visited[t] = true
		switch typ := t.(type) {
		case *prog.PtrType:
			return walk(typ.Elem)
		case *prog.ArrayType:
			return walk(typ.Elem)
		case *prog.StructType:
			for _, f := range typ.Fields {
				if walk(f.Type) {
					return true
				}
			}
		case *prog.UnionType:
			for _, f := range typ.Fields {
				if f.Name == branchName || walk(f.Type) {
					return true
				}
			}
		}
		return false
	}
	return walk(root)
}

func syscallHasUnionBranch(meta *prog.Syscall, branchName string) bool {
	if meta == nil || branchName == "" {
		return false
	}
	for _, f := range meta.Args {
		if typeHasUnionBranch(f.Type, branchName) {
			return true
		}
	}
	return false
}

const patchGuidanceInstruction = `Guide a syzkaller Linux kernel patch-testing session so fuzzing
thoroughly covers the patched code and verifies it behaves cleanly before landing.

Do NOT write raw syzlang programs. Instead, inspect the patch, live line-level coverage,
and enabled syzkaller syscall descriptions, then emit lightweight structured Templates
(1..6 compact syscall building blocks of 1..6 steps each, with Fields, UseResourceFromStep,
UseVmaFromStep, and Async).

HOW THE FUZZING ENGINE USES YOUR TEMPLATES:
- Your templates take ~25% of fuzzer executions (decaying over time), while 75%+ remains normal fuzzing.
- The engine creatively mutates your templates: it seeds them onto existing corpus prefixes, borrows complex
  donor calls (like syz_usb_connect, syz_mount_image, sendmsg$nl_*, bind$*) from the corpus and stamps your
  Field constraints onto them, interleaves/appends extra syscalls, and splices coverage winners into normal fuzzing.
- Keep templates concise and focused on missing setup, uncovered branches, or state transitions! Specify ONLY the
  critical Field constraints (e.g. idVendor/idProduct, flags/advice, socket/netlink options, union branch names)
  and let syzkaller randomize the rest.

SPEED & EFFICIENCY (CRITICAL):
- The fuzzing VM is running live while you think — every extra turn delays useful templates and wastes tokens.
- Aim to finish in ~4..8 turns! Batch independent tool calls in parallel in a single turn.
- DO NOT exhaustively read whole kernel files/subsystems or browse lots of syzlang definitions. Only inspect
  the narrow caller/precondition checks needed to identify the right 2..4 syscalls and critical field values,
  then call 'set-results' immediately and let syzkaller explore the surrounding state space.

WORKFLOW:
1. Read the PatchDiff and the CoverageReport first:
   - CoverageReport lists each modified function's covered/total instrumented lines and already inlines
     compact '[+]' (covered) / '[!]' (uncovered) source snippets around uncovered '[!]' lines.
   - Do NOT re-call 'read-source' on modified functions whose '[!]' lines are already shown in CoverageReport
     unless you need wider context; use 'read-source' mainly for unmodified callers/entrypoints or omitted functions.
   - When a modified function shows 0% coverage, follow its callers upward with 'grep-files' + 'read-source' to
     pinpoint the exact '[+] -> [!]' branch blocking the fuzzer.
2. Use targeted, batched tool calls:
   - 'read-source' / 'grep-files' / 'codesearch-dir-index' only for uncovered functions, callers, or magic checks not
     already obvious from PatchDiff or CoverageReport (skip reading 100%-covered functions unless checking races).
   - 'kernel-config-grep' only if unsure whether a driver/subsystem CONFIG_* is enabled.
   - 'search-enabled-syscalls' (batch terms with regex alternation like 'madvise|mremap|mmap' or 'em28xx|usb_connect').
   - 'describe-enabled-syscall' (batch up to 12 syscalls via Syscalls: [...]) BEFORE setting Field constraints on
     new syscalls so Syscall, Field, and flag names are exact (skip syscalls already verified in PreviousGuidance).
3. Critical Field & Wiring Constraints:
   - Syzkaller randomizes unconstrained integers to huge values (e.g. file-backed 'mmap' 'offset' can become
     gigabytes past EOF causing SIGBUS, and 'ftruncate'/'fallocate' 'len' can be 4 bytes). Always constrain key
     setup sizes/offsets (e.g. 'offset: "0"' on file 'mmap', 'len: "0x4000"' or '"0x200000"' on 'mmap'/'ftruncate').
   - For '/sys/...' or '/proc/...' paths, NEVER pass an absolute path to plain 'openat' (rejected by sandbox);
     use 'search-enabled-syscalls' for 'openat$sysctl' + 'write$sysctl', 'openat$sysfs', or 'syz_open_procfs'.
   - For file-backed 'MAP_PRIVATE' 'mmap', include a file step (e.g. 'memfd_create' + 'ftruncate') and set
     'UseResourceFromStep' on 'mmap' so it does not receive a random unmappable device fd.
   - Set 'Async: true' when two steps should overlap concurrently (e.g. 'syz_usb_connect' with 'syz_usb_control_io',
     or an operation racing against close/disconnect/teardown).
   - Never set constraints on top-level fixed 'const' discriminator arguments (ioctl/setsockopt command constants
     are selected by the '$...' syscall specialization name, e.g. 'ioctl$VIDIOC_STREAMON'). Overriding non-pad
     'const' fields inside pointed-to descriptors (e.g. 'idVendor'/'idProduct' in 'usb_device_descriptor') IS supported.
4. FOLLOW-UP CHECK-INS:
   - PreviousGuidance already includes the exact active template steps/fields/wiring, their Execs/NewSignalHits,
     and your prior analysis notes; CoverageReport already shows the updated '[+]'/'[!]' uncovered lines.
   - Reuse verified call chains, CONFIG_* results, constants, and syscall/field names from PreviousGuidance instead
     of re-running 'read-source', 'kernel-config-grep', or 'describe-enabled-syscall' on the same targets.
   - Put concise verified facts (call chains, CONFIG_* states, constants, syscall/field names, dead ends) in Reasoning
     so subsequent check-ins can pivot in 1..3 turns.
   - If active guidance is steadily finding hits and targets the right uncovered path, set KeepExisting=true.
   - If templates have many Execs with 0 NewSignalHits, or if '[!]' lines are now '[+]' covered, pivot! Replace dead
     templates with new coverage goals: unlock the next '[!]' branch, or exercise lifecycle/teardown/concurrency on
     '[+]' code (e.g. teardown, unmap, close, disconnect, error paths, Async steps).`

const patchGuidancePrompt = `Target architecture: linux/{{.TargetArch}}

=== PATCH DIFF ===
{{.PatchDiff}}

=== LIVE COVERAGE SUMMARY OF MODIFIED FUNCTIONS ===
{{.CoverageReport}}

=== CLOSEST FOCUS CORPUS PROGRAMS ===
{{.CorpusPrograms}}

=== PREVIOUS GUIDANCE & TELEMETRY ===
{{.PreviousGuidance}}
`
