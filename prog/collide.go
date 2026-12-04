// Copyright 2021 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Contains prog transformations that intend to trigger more races.

package prog

import (
	"fmt"
	"maps"
	"math/rand"
	"slices"
)

// The executor has no more than 32 threads that are used both for async calls and for calls
// that timed out. If we just ignore that limit, we could end up generating programs that
// would force the executor to fail and thus stall the fuzzing process.
// As an educated guess, let's use no more than 24 async calls to let executor handle everything.
const maxAsyncPerProg = 24

// AssignRandomAsync ensures that if an async call produces a resource, then
// it is distanced from a call consuming the resource at least
// by one non-async call.
// This does not give 100% guarantee that the async call finishes
// by that time, but hopefully this is enough for most cases.
func AssignRandomAsync(origProg *Prog, rand *rand.Rand) *Prog {
	var unassigned map[*ResultArg]bool
	leftAsync := maxAsyncPerProg
	prog := origProg.Clone()
	for i := len(prog.Calls) - 1; i >= 0 && leftAsync > 0; i-- {
		call := prog.Calls[i]
		producesUnassigned := false
		consumes := make(map[*ResultArg]bool)
		ForeachArg(call, func(arg Arg, ctx *ArgCtx) {
			res, ok := arg.(*ResultArg)
			if !ok {
				return
			}
			if res.Dir() != DirIn && unassigned[res] {
				// If this call is made async, at least one of the resources
				// will be empty when it's needed.
				producesUnassigned = true
			}
			if res.Dir() != DirOut {
				consumes[res.Res] = true
			}
		})
		// Make async with a 66% chance (but never the last call).
		if !producesUnassigned && i+1 != len(prog.Calls) && rand.Intn(3) != 0 {
			call.Props.Async = true
			for res := range consumes {
				unassigned[res] = true
			}
			leftAsync--
		} else {
			call.Props.Async = false
			unassigned = consumes
		}
	}

	return prog
}

var rerunSteps = []int{32, 64}

func AssignRandomRerun(prog *Prog, rand *rand.Rand) {
	for i := 0; i+1 < len(prog.Calls); i++ {
		if !prog.Calls[i].Props.Async || rand.Intn(4) != 0 {
			continue
		}
		if prog.Calls[i].Props.FailNth != 0 || prog.Calls[i+1].Props.FailNth != 0 {
			continue
		}
		// We assign rerun to consecutive pairs of calls, where the first call is async.
		// TODO: consider assigning rerun also to non-collided progs.
		rerun := rerunSteps[rand.Intn(len(rerunSteps))]
		prog.Calls[i].Props.Rerun = rerun
		prog.Calls[i+1].Props.Rerun = rerun
		i++
	}
}

// DoubleExecCollide appends prog to itself, but lets the second part only reference resource from the first one.
// Then we execute all the duplicated calls simultaneously.
// This somehow resembles the way the previous collide mode was implemented - a program was executed
// normally and then one more time again, while keeping resource values from the first execution and
// not waiting until every other call finishes.
func DoubleExecCollide(origProg *Prog, rand *rand.Rand) (*Prog, error) {
	if len(origProg.Calls)*2 > MaxCalls {
		return nil, fmt.Errorf("the prog is too big for the DoubleExecCollide transformation")
	}
	prog := origProg.Clone()
	dupCalls := cloneCalls(prog.Calls, nil)
	leftAsync := maxAsyncPerProg
	for _, c := range dupCalls {
		if leftAsync == 0 {
			break
		}
		c.Props.Async = true
		leftAsync--
	}
	prog.Calls = append(prog.Calls, dupCalls...)
	return prog, nil
}

// DupCallCollide duplicates some of the calls in the program and marks them async.
// This should hopefully trigger races in a more granular way than DoubleExecCollide.
func DupCallCollide(origProg *Prog, rand *rand.Rand) (*Prog, error) {
	if len(origProg.Calls) < 2 {
		// For 1-call programs the behavior is similar to DoubleExecCollide.
		return nil, fmt.Errorf("the prog is too small for the transformation")
	}
	// By default let's duplicate 1/3 calls in the original program (but at least one).
	insert := max(len(origProg.Calls)/3, 1)
	insert = min(insert, maxAsyncPerProg)
	insert = min(insert, MaxCalls-len(origProg.Calls))
	if insert == 0 {
		return nil, fmt.Errorf("no calls could be duplicated")
	}
	duplicate := map[int]bool{}
	for _, pos := range rand.Perm(len(origProg.Calls))[:insert] {
		duplicate[pos] = true
	}
	prog := origProg.Clone()
	var retCalls []*Call
	for i, c := range prog.Calls {
		if duplicate[i] {
			dupCall := cloneCall(c, nil)
			dupCall.Props.Async = true
			retCalls = append(retCalls, dupCall)
		}
		retCalls = append(retCalls, c)
	}
	prog.Calls = retCalls
	return prog, nil
}

type collideVmaRange struct {
	addr uint64
	size uint64
}

type raceCollideState struct {
	envEnd         int
	envArgs        map[*ResultArg]*ResultArg
	envResources   []*ResultArg
	priorResources []*ResultArg
	priorVmas      []collideVmaRange
}

func collectEnvState(calls []*Call) (int, map[*ResultArg]*ResultArg, []*ResultArg) {
	envEnd := 0
	for i, c := range calls {
		if isEnvSetupCall(c) {
			envEnd = i + 1
		}
	}
	envArgs := make(map[*ResultArg]*ResultArg)
	var envResources []*ResultArg
	for _, c := range calls[:envEnd] {
		ForeachArg(c, func(arg Arg, _ *ArgCtx) {
			r, ok := arg.(*ResultArg)
			if !ok {
				return
			}
			envArgs[r] = r
			if r.Dir() != DirIn && r.Size() <= 8 && !slices.Contains(envResources, r) {
				envResources = append(envResources, r)
			}
		})
	}
	return envEnd, envArgs, envResources
}

func collectPriorResources(calls []*Call) ([]*ResultArg, []collideVmaRange) {
	var priorResources []*ResultArg
	var priorVmas []collideVmaRange
	for _, c := range calls {
		ForeachArg(c, func(arg Arg, _ *ArgCtx) {
			switch a := arg.(type) {
			case *ResultArg:
				if a.Dir() != DirIn && a.Size() <= 8 && !slices.Contains(priorResources, a) {
					priorResources = append(priorResources, a)
				}
			case *PointerArg:
				if _, ok := a.Type().(*VmaType); ok && a.VmaSize > 0 && a.Address%1024 == 0 {
					vr := collideVmaRange{addr: a.Address, size: a.VmaSize}
					if !slices.Contains(priorVmas, vr) {
						priorVmas = append(priorVmas, vr)
					}
				}
			}
		})
	}
	return priorResources, priorVmas
}

// SetupRaceCollide keeps environment and resource-producing setup calls synchronous so kernel
// objects reach a valid state, then races the operational tail either against a synthesized
// destructor call (close, syz_usb_disconnect, munmap) or against a concurrent sibling operation.
func SetupRaceCollide(origProg *Prog, rnd *rand.Rand, enabled map[*Syscall]bool) (*Prog, error) {
	if len(origProg.Calls) == 0 {
		return nil, fmt.Errorf("empty program")
	}
	p := origProg.Clone()
	for _, c := range p.Calls {
		c.Props = CallProps{}
	}

	envEnd, envArgs, envResources := collectEnvState(p.Calls)
	body := p.Calls[envEnd:]
	if len(body) == 0 {
		if len(p.Calls)+2 <= MaxCalls {
			if dtor1 := pickResourceDestructor(p.Target, envResources, rnd, enabled); dtor1 != nil {
				dtor2 := cloneCall(dtor1, nil)
				dtor1.Props.Async = true
				p.Calls = append(p.Calls, dtor1, dtor2)
				p.debugValidate()
				return p, nil
			}
		}
		return nil, fmt.Errorf("only environment setup calls in program")
	}

	// Collect resources and VMA mappings established strictly before the final body call,
	// so racing body[len(body)-1] (Async: true) against a destructor never references an
	// unassigned ResultArg produced by body[len(body)-1] itself.
	priorResources, priorVmas := collectPriorResources(body[:len(body)-1])
	st := raceCollideState{
		envEnd:         envEnd,
		envArgs:        envArgs,
		envResources:   envResources,
		priorResources: priorResources,
		priorVmas:      priorVmas,
	}

	if len(p.Calls) < MaxCalls && (len(body) == 1 || rnd.Intn(5) < 3) {
		if trySetupDestructorRace(p, st, rnd, enabled) {
			p.debugValidate()
			return p, nil
		}
	}

	// Mode B: keep setup calls synchronous and race the operational tail.
	if err := applySiblingRace(p, body, rnd); err != nil {
		return nil, err
	}
	p.debugValidate()
	return p, nil
}

func trySetupDestructorRace(p *Prog, st raceCollideState, rnd *rand.Rand, enabled map[*Syscall]bool) bool {
	dtorCall, cleanupCall, usesEnvRes := pickSetupDestructor(
		p.Target, st.priorResources, st.priorVmas, st.envResources, rnd, enabled)
	if dtorCall == nil {
		return false
	}
	lastOp := p.Calls[len(p.Calls)-1]
	lastOp.Props.Async = true
	if lastOp.Ret == nil && rnd.Intn(2) == 0 {
		lastOp.Props.Rerun = 8
	}
	p.Calls = append(p.Calls, dtorCall)

	// For compact self-contained lifecycles, unroll 2..3 fresh setup+race+teardown
	// trials so one-shot state transitions get multiple independent race attempts.
	trialLen := len(p.Calls) - st.envEnd
	if cleanupCall != nil {
		trialLen++
	}
	maxReps := (MaxCalls - st.envEnd) / max(1, trialLen)
	if usesEnvRes || trialLen > 8 || maxReps < 2 || rnd.Intn(3) == 0 {
		return true
	}
	if cleanupCall != nil {
		p.Calls = append(p.Calls, cleanupCall)
	}
	trialTemplate := slices.Clone(p.Calls[st.envEnd:])
	reps := 2
	if maxReps >= 3 && rnd.Intn(2) == 0 {
		reps = 3
	}
	for range reps - 1 {
		clonedTrial := cloneCalls(trialTemplate, maps.Clone(st.envArgs))
		p.Calls = append(p.Calls, clonedTrial...)
	}
	return true
}

func applySiblingRace(p *Prog, body []*Call, rnd *rand.Rand) error {
	setupEnd := 0
	for i := range len(body) - 1 {
		if callProducesUsedResource(body[i]) {
			setupEnd = i + 1
		}
	}
	if setupEnd == 0 && len(body) >= 2 && callHasVma(body[0]) {
		setupEnd = 1
	}
	if maxTail := 2 + rnd.Intn(2); len(body)-setupEnd > maxTail {
		setupEnd = len(body) - maxTail
	}

	tail := body[setupEnd:]
	if len(tail) == 1 {
		if len(p.Calls) >= MaxCalls {
			return fmt.Errorf("the prog is too big to duplicate tail call")
		}
		op := tail[0]
		dupOp := cloneCall(op, nil)
		op.Props.Async = true
		if op.Ret == nil && rnd.Intn(2) == 0 {
			op.Props.Rerun = 16
			dupOp.Props.Rerun = 16
		}
		p.Calls = append(p.Calls, dupOp)
		return nil
	}
	for i := range len(tail) - 1 {
		tail[i].Props.Async = true
	}
	a, b := tail[len(tail)-2], tail[len(tail)-1]
	if a.Ret == nil && b.Ret == nil && rnd.Intn(2) == 0 {
		a.Props.Rerun = 16
		b.Props.Rerun = 16
	}
	return nil
}

func isEnvSetupCall(c *Call) bool {
	a := c.Meta.Attrs
	return a.NoMinimize || a.NoGenerate || a.Timeout >= 1000 || a.ProgTimeout > 0 || a.BreaksReturns
}

func callProducesUsedResource(c *Call) bool {
	found := false
	ForeachArg(c, func(arg Arg, _ *ArgCtx) {
		if r, ok := arg.(*ResultArg); ok && r.Dir() != DirIn && len(r.uses) > 0 {
			found = true
		}
	})
	return found
}

func callHasVma(c *Call) bool {
	found := false
	ForeachArg(c, func(arg Arg, _ *ArgCtx) {
		if a, ok := arg.(*PointerArg); ok {
			if _, isVma := a.Type().(*VmaType); isVma && a.VmaSize > 0 {
				found = true
			}
		}
	})
	return found
}

func syscallUsable(meta *Syscall, enabled map[*Syscall]bool) bool {
	if meta == nil || meta.Attrs.Disabled {
		return false
	}
	return enabled == nil || enabled[meta]
}

func pickSetupDestructor(target *Target, bodyRes []*ResultArg, bodyVmas []collideVmaRange,
	envRes []*ResultArg, rnd *rand.Rand, enabled map[*Syscall]bool) (dtor, cleanup *Call, usesEnv bool) {
	tryVma := func() (*Call, *Call) {
		if len(bodyVmas) == 0 {
			return nil, nil
		}
		meta := target.SyscallMap["munmap"]
		if !syscallUsable(meta, enabled) || len(meta.Args) != 2 {
			return nil, nil
		}
		vr := bodyVmas[rnd.Intn(len(bodyVmas))]
		ps := max(uint64(1024), target.PageSize)
		if vr.size >= 2*ps && vr.size%ps == 0 && rnd.Intn(2) == 0 {
			unmapAddr := vr.addr
			if rnd.Intn(2) == 0 {
				unmapAddr = vr.addr + vr.size - ps
			}
			return makeMunmapCall(meta, unmapAddr, ps), makeMunmapCall(meta, vr.addr, vr.size)
		}
		return makeMunmapCall(meta, vr.addr, vr.size), nil
	}

	if len(bodyRes) > 0 && len(bodyVmas) > 0 {
		if rnd.Intn(2) == 0 {
			if c := pickResourceDestructor(target, bodyRes, rnd, enabled); c != nil {
				return c, nil, false
			}
		}
		if c, cl := tryVma(); c != nil {
			return c, cl, false
		}
	}
	if c := pickResourceDestructor(target, bodyRes, rnd, enabled); c != nil {
		return c, nil, false
	}
	if c, cl := tryVma(); c != nil {
		return c, cl, false
	}
	if c := pickResourceDestructor(target, envRes, rnd, enabled); c != nil {
		return c, nil, true
	}
	return nil, nil, false
}

func pickResourceDestructor(target *Target, resources []*ResultArg, rnd *rand.Rand,
	enabled map[*Syscall]bool) *Call {
	if len(resources) == 0 {
		return nil
	}
	candidates := []string{"syz_usb_disconnect", "close"}
	for _, idx := range rnd.Perm(len(resources)) {
		r := resources[idx]
		resType, ok := r.Type().(*ResourceType)
		if !ok || resType.Desc == nil {
			continue
		}
		for _, name := range candidates {
			meta := target.SyscallMap[name]
			if !syscallUsable(meta, enabled) || len(meta.Args) != 1 || meta.Ret != nil {
				continue
			}
			argRes, ok := meta.Args[0].Type.(*ResourceType)
			if !ok || argRes.Desc == nil {
				continue
			}
			if slices.Contains(resType.Desc.Kind, argRes.Desc.Name) {
				dir := meta.Args[0].Dir(DirIn)
				return MakeCall(meta, []Arg{MakeResultArg(argRes, dir, r, 0)})
			}
		}
	}
	return nil
}

func makeMunmapCall(meta *Syscall, addr, size uint64) *Call {
	arg0 := MakeVmaPointerArg(meta.Args[0].Type, meta.Args[0].Dir(DirIn), addr, size)
	arg1 := MakeConstArg(meta.Args[1].Type, meta.Args[1].Dir(DirIn), size)
	return MakeCall(meta, []Arg{arg0, arg1})
}
