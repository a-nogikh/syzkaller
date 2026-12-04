// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveConstExpr(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)

	protRead, isOr, err := ResolveConstExpr(target, "PROT_READ")
	require.NoError(t, err)
	assert.False(t, isOr)
	assert.Equal(t, target.ConstMap["PROT_READ"], protRead)

	protRW, isOr, err := ResolveConstExpr(target, "PROT_READ | PROT_WRITE")
	require.NoError(t, err)
	assert.True(t, isOr)
	assert.Equal(t, target.ConstMap["PROT_READ"]|target.ConstMap["PROT_WRITE"], protRW)

	hexVal, isOr, err := ResolveConstExpr(target, "0xeb1a")
	require.NoError(t, err)
	assert.False(t, isOr)
	assert.Equal(t, uint64(0xeb1a), hexVal)

	negVal, isOr, err := ResolveConstExpr(target, "-1")
	require.NoError(t, err)
	assert.False(t, isOr)
	assert.Equal(t, ^uint64(0), negVal)

	_, _, err = ResolveConstExpr(target, "DOES_NOT_EXIST_CONST_XYZ")
	require.Error(t, err)
}

func TestSyscallFieldIntrospection(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)

	mmapCall := target.SyscallMap["mmap"]
	require.NotNil(t, mmapCall)
	assert.True(t, SyscallHasField(mmapCall, "prot"))
	assert.True(t, SyscallHasField(mmapCall, "flags"))
	assert.False(t, SyscallHasField(mmapCall, "nonexistent_field_xyz"))

	fields := SyscallFieldNames(mmapCall, 3)
	assert.Contains(t, fields, "addr")
	assert.Contains(t, fields, "len")
	assert.Contains(t, fields, "prot")

	pipeCall := target.SyscallMap["pipe2"]
	require.NotNil(t, pipeCall)
	assert.True(t, SyscallHasField(pipeCall, "pipefd"))
	assert.True(t, SyscallHasField(pipeCall, "flags"))
}

func TestTemplateFingerprintAndAdaptiveWeight(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)

	t1 := &CallTemplate{
		ID:     "t1",
		Intent: "first",
		Steps: []TemplateStep{
			{Syscall: target.SyscallMap["openat"], UseResourceFromStep: -1, UseVmaFromStep: -1},
		},
	}
	t2 := &CallTemplate{
		ID:     "t2",
		Intent: "second",
		Steps: []TemplateStep{
			{Syscall: target.SyscallMap["mmap"], UseResourceFromStep: -1, UseVmaFromStep: -1},
		},
	}
	g1 := &PatchGuidance{
		Templates: []*CallTemplate{t1, t2},
	}
	g2 := &PatchGuidance{
		Templates: []*CallTemplate{t2, t1},
	}
	fp1 := g1.Fingerprint()
	assert.NotEmpty(t, fp1)
	assert.Equal(t, fp1, g2.Fingerprint())

	// Telemetry updates must not alter the policy fingerprint.
	t1.Execs.Store(5000)
	t2.NewSignalHits.Store(10)
	assert.Equal(t, fp1, g1.Fingerprint())
	assert.False(t, g1.AllTemplatesStalled(2000))

	t2.NewSignalHits.Store(0)
	t2.Execs.Store(2500)
	assert.True(t, g1.AllTemplatesStalled(2000))

	// Template with hits and low execs should dominate selection over stalled template.
	t2.NewSignalHits.Store(8)
	t2.Execs.Store(100)
	rnd := rand.New(rand.NewSource(42))
	t2Count := 0
	for range 200 {
		if g1.ChooseTemplate(rnd) == t2 {
			t2Count++
		}
	}
	assert.Greater(t, t2Count, 170)
}

func TestTemplateGenerateGuidedAndDirOutSafety(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	ct := target.DefaultChoiceTable()

	protRW := target.ConstMap["PROT_READ"] | target.ConstMap["PROT_WRITE"]
	mapAnonPriv := target.ConstMap["MAP_PRIVATE"] | target.ConstMap["MAP_ANONYMOUS"]
	madvCollapse := target.ConstMap["MADV_COLLAPSE"]

	// Template 1 exercises VMA sharing (mmap -> mprotect -> madvise) and bitmask flags.
	vmaTmpl := &CallTemplate{
		ID:     "vma-collapse",
		Intent: "map RW anon VMA and collapse",
		Steps: []TemplateStep{
			{
				Syscall:             target.SyscallMap["mmap"],
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
				Fields: []FieldConstraint{
					{Field: "prot", IntVal: protRW, MaskSet: protRW, HasInt: true},
					{Field: "flags", IntVal: mapAnonPriv, MaskSet: mapAnonPriv, HasInt: true},
				},
			},
			{
				Syscall:             target.SyscallMap["mprotect"],
				UseResourceFromStep: -1,
				UseVmaFromStep:      0,
				Fields: []FieldConstraint{
					{Field: "prot", IntVal: protRW, HasInt: true},
				},
			},
			{
				Syscall:             target.SyscallMap["madvise"],
				UseResourceFromStep: -1,
				UseVmaFromStep:      0,
				Fields: []FieldConstraint{
					{Field: "advice", IntVal: madvCollapse, HasInt: true},
				},
			},
		},
	}

	// Template 2 exercises DirOut resource arrays (pipe2 creates two fds inside a DirOut
	// struct) followed by read/write consuming step 0's produced resources (40e77d72c check).
	pipeTmpl := &CallTemplate{
		ID:     "pipe-rw",
		Intent: "pipe2 DirOut resource safety",
		Steps: []TemplateStep{
			{
				Syscall:             target.SyscallMap["pipe2"],
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
			{
				Syscall:             target.SyscallMap["write"],
				UseResourceFromStep: 0,
				UseVmaFromStep:      -1,
				Fields: []FieldConstraint{
					{Field: "buf", StrVal: "hello-llm"},
				},
			},
			{
				Syscall:             target.SyscallMap["read"],
				UseResourceFromStep: 0,
				UseVmaFromStep:      -1,
			},
		},
	}

	seedProg, err := target.Deserialize([]byte(`r0 = openat(0xffffffffffffff9c, &AUTO='./file0\x00', 0x42, 0x1ff)
write(r0, &AUTO="abcd", 0x4)
`), Strict)
	require.NoError(t, err)
	corpus := []*Prog{seedProg}

	guidance := &PatchGuidance{
		Templates: []*CallTemplate{vmaTmpl, pipeTmpl},
	}

	rs := rand.NewSource(12345)
	sawSharedVma := false
	for range 80 {
		p, used := target.GenerateGuided(rs, 12, ct, corpus, guidance)
		require.NotNil(t, p)
		require.NotNil(t, used)
		require.NoError(t, p.validate())

		if used == vmaTmpl {
			mmapAddrs := make(map[uint64]bool)
			sawCollapse := false
			for _, c := range p.Calls {
				if c.Meta.Name == "mmap" {
					mmapAddrs[c.Args[0].(*PointerArg).Address] = true
				}
				if c.Meta.Name == "madvise" && c.Args[2].(*ConstArg).Val == madvCollapse {
					sawCollapse = true
					if addr := c.Args[0].(*PointerArg).Address; addr != 0 && mmapAddrs[addr] {
						sawSharedVma = true
					}
				}
			}
			assert.True(t, sawCollapse)
		}
	}
	assert.True(t, sawSharedVma)
}

func TestTemplateMutatePrefixGraftAndDonorBorrow(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	ct := target.DefaultChoiceTable()

	donorProg, err := target.Deserialize([]byte(`r0 = socket$inet6(0xa, 0x1, 0x0)
bind$inet6(r0, &AUTO={0xa, 0x0, 0x0, @loopback, 0x0}, 0x1c)
`), Strict)
	require.NoError(t, err)

	baseProg, err := target.Deserialize([]byte(`r0 = openat(0xffffffffffffff9c, &AUTO='./file0\x00', 0x0, 0x0)
`), Strict)
	require.NoError(t, err)

	sockListenTmpl := &CallTemplate{
		ID:     "inet6-listen",
		Intent: "borrow socket+bind from corpus and append listen",
		Steps: []TemplateStep{
			{
				Syscall:             target.SyscallMap["bind$inet6"],
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
			{
				Syscall:             target.SyscallMap["listen"],
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
				Fields: []FieldConstraint{
					{Field: "backlog", IntVal: 0x77, HasInt: true},
				},
			},
		},
	}

	openReadTmpl := &CallTemplate{
		ID:     "open-read-graft",
		Intent: "patch openat flags and graft read onto r0",
		Steps: []TemplateStep{
			{
				Syscall:             target.SyscallMap["openat"],
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
				Fields: []FieldConstraint{
					{Field: "flags", IntVal: 0x42, HasInt: true},
				},
			},
			{
				Syscall:             target.SyscallMap["read"],
				UseResourceFromStep: 0,
				UseVmaFromStep:      -1,
			},
		},
	}

	rs := rand.NewSource(99)
	sawDonorListen := false
	sawOpenRead := false
	for range 60 {
		var used *CallTemplate
		p := baseProg.Clone()
		opts := DefaultMutateOpts
		opts.ExpectedIterations = 1
		opts.ApplyTemplateWeight = 10000
		opts.SquashWeight = 0
		opts.SpliceWeight = 0
		opts.InsertWeight = 0
		opts.MutateArgWeight = 0
		opts.RemoveCallWeight = 0
		opts.Guidance = &PatchGuidance{Templates: []*CallTemplate{sockListenTmpl, openReadTmpl}}
		opts.UsedTemplate = &used

		p.MutateWithOpts(rs, 15, ct, nil, []*Prog{donorProg, baseProg}, opts)
		require.NoError(t, p.validate())
		if used == sockListenTmpl {
			serialized := string(p.Serialize())
			if strings.Contains(serialized, "socket$inet6") &&
				strings.Contains(serialized, "bind$inet6") &&
				strings.Contains(serialized, "listen(") {
				sawDonorListen = true
			}
		}
		if used == openReadTmpl {
			for i := 0; i+1 < len(p.Calls); i++ {
				if p.Calls[i].Meta.Name == "openat" &&
					p.Calls[i].Args[2].(*ConstArg).Val == 0x42 &&
					p.Calls[i+1].Meta.Name == "read" &&
					p.Calls[i+1].Args[0].(*ResultArg).Res == p.Calls[i].Ret {
					sawOpenRead = true
				}
			}
		}
	}
	assert.True(t, sawDonorListen)
	assert.True(t, sawOpenRead)
}

func TestTemplateFingerprintNilSafety(t *testing.T) {
	target := initTargetTest(t, "test", "64")
	var nilGuidance *PatchGuidance
	assert.Equal(t, "", nilGuidance.Fingerprint())

	g := &PatchGuidance{
		Templates: []*CallTemplate{
			nil,
			{
				ID:     "t-valid",
				Intent: "valid",
				Steps: []TemplateStep{
					{
						Syscall:             target.SyscallMap["test$int"],
						UseResourceFromStep: -1,
						UseVmaFromStep:      -1,
					},
				},
			},
			{ID: "t-empty"},
		},
	}
	fp := g.Fingerprint()
	assert.NotEmpty(t, fp)
	rnd := rand.New(rand.NewSource(1))
	chosen := g.ChooseTemplate(rnd)
	require.NotNil(t, chosen)
	assert.Equal(t, "t-valid", chosen.ID)
	assert.False(t, g.AllTemplatesStalled(10))
}

func TestTemplateDirtyStepCallsRegression(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	ct := target.DefaultChoiceTable()

	// Step 0 (openat) is placed at call index 5 with NO step modifications so
	// tryPrefixGraft matches stepCalls[0] = p.Calls[5], and whenever tryPrefixGraft
	// falls through to Strategy 2 (on the 35% roll or when len(p.Calls) >= ncalls),
	// Strategy 2's sub-slice instantiation must NEVER wire a forward reference to p.Calls[5].
	tailOpenProg, err := target.Deserialize([]byte(`getpid()
getuid()
geteuid()
getgid()
getegid()
r0 = openat(0xffffffffffffff9c, &AUTO='./file0\x00', 0x42, 0x1ff)
`), Strict)
	require.NoError(t, err)

	tmpl := &CallTemplate{
		ID:     "tail-open-subslice",
		Intent: "regression test for stepCalls isolation between Strategy 1 and Strategy 2",
		Steps: []TemplateStep{
			{
				Syscall:             target.SyscallMap["openat"],
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
			{
				Syscall:             target.SyscallMap["write"],
				UseResourceFromStep: 0,
				UseVmaFromStep:      -1,
			},
			{
				Syscall:             target.SyscallMap["fsync"],
				UseResourceFromStep: 0,
				UseVmaFromStep:      -1,
			},
		},
	}

	rs := rand.NewSource(2026)
	for range 300 {
		p := tailOpenProg.Clone()
		opts := DefaultMutateOpts
		opts.ExpectedIterations = 2
		opts.ApplyTemplateWeight = 10000
		opts.Guidance = &PatchGuidance{Templates: []*CallTemplate{tmpl}}
		p.MutateWithOpts(rs, 7, ct, nil, []*Prog{tailOpenProg}, opts)
		require.NoError(t, p.validate())
		assert.LessOrEqual(t, len(p.Calls), 7)
		serialized := p.Serialize()
		assert.NotEmpty(t, serialized)
	}

	// Also verify GenerateGuided strictly honors caller ncalls even when ncalls < len(tmpl.Steps)+2.
	pShort, _ := target.GenerateGuided(rs, 2, ct, nil, &PatchGuidance{Templates: []*CallTemplate{tmpl}})
	require.NotNil(t, pShort)
	require.NoError(t, pShort.validate())
	assert.LessOrEqual(t, len(pShort.Calls), 2)
}

func TestTemplateConstTypeAndUnionConstraints(t *testing.T) {
	// 1. Verify pointed-to non-pad ConstType (f1) IS stamped while top-level ConstType (a) stays intact.
	testTarget := initTargetTest(t, "test", "64")
	testCT := testTarget.DefaultChoiceTable()
	autoCall := testTarget.SyscallMap["test$auto0"]
	require.NotNil(t, autoCall)

	constTmpl := &CallTemplate{
		ID:     "const-in-ptr",
		Intent: "stamp struct ConstType without corrupting top-level discriminator",
		Steps: []TemplateStep{
			{
				Syscall:             autoCall,
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
				Fields: []FieldConstraint{
					{Field: "a", IntVal: 0x99, HasInt: true},
					{Field: "f1", IntVal: 0xeb1a, HasInt: true},
					{Field: "f2", IntVal: 0x2821, HasInt: true},
				},
			},
		},
	}
	pAuto, usedAuto := testTarget.GenerateGuided(rand.NewSource(11), 1, testCT, nil, &PatchGuidance{
		Templates: []*CallTemplate{constTmpl},
	})
	require.NotNil(t, usedAuto)
	require.NoError(t, pAuto.validate())
	require.Len(t, pAuto.Calls, 1)
	assert.Equal(t, uint64(0x42), pAuto.Calls[0].Args[0].(*ConstArg).Val, "top-level ConstType must not change")
	innerStruct := pAuto.Calls[0].Args[1].(*PointerArg).Res.(*GroupArg)
	assert.Equal(t, uint64(0xeb1a), innerStruct.Inner[1].(*ConstArg).Val, "struct ConstType must be stamped")
	assert.Equal(t, uint64(0x2821), innerStruct.Inner[2].(*ConstArg).Val)

	// 2. Verify array-of-unions switches distinct branches and stamps branch scalar values.
	arrUnionCall := testTarget.SyscallMap["test$array0"]
	require.NotNil(t, arrUnionCall)
	unionTmpl := &CallTemplate{
		ID:     "union-branches",
		Intent: "switch union option and stamp branch scalar value",
		Steps: []TemplateStep{
			{
				Syscall:             arrUnionCall,
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
				Fields: []FieldConstraint{
					{Field: "f1", IntVal: 0x1337, HasInt: true},
				},
			},
		},
	}
	rs := rand.NewSource(33)
	sawBranchVal := false
	for range 20 {
		pu, _ := testTarget.GenerateGuided(rs, 1, testCT, nil, &PatchGuidance{Templates: []*CallTemplate{unionTmpl}})
		require.NoError(t, pu.validate())
		grp := pu.Calls[0].Args[0].(*PointerArg).Res.(*GroupArg)
		arr := grp.Inner[1].(*GroupArg)
		for _, elem := range arr.Inner {
			uArg := elem.(*UnionArg)
			if uArg.Index == 1 && uArg.Option.(*ConstArg).Val == 0x1337 {
				sawBranchVal = true
			}
		}
	}
	assert.True(t, sawBranchVal)

	// 3. Verify real Linux syz_usb_connect idVendor/idProduct ConstType stamping and nested netlink unions.
	linuxTarget, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	linuxCT := linuxTarget.DefaultChoiceTable()
	usbCall := linuxTarget.SyscallMap["syz_usb_connect"]
	require.NotNil(t, usbCall)

	usbTmpl := &CallTemplate{
		ID:     "usb-em28xx",
		Intent: "stamp em28xx VID/PID inside usb_device_descriptor",
		Steps: []TemplateStep{
			{
				Syscall:             usbCall,
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
				Fields: []FieldConstraint{
					{Field: "idVendor", IntVal: 0xeb1a, HasInt: true},
					{Field: "idProduct", IntVal: 0x2821, HasInt: true},
				},
			},
		},
	}
	pUSB, _ := linuxTarget.GenerateGuided(rand.NewSource(5), 2, linuxCT, nil, &PatchGuidance{
		Templates: []*CallTemplate{usbTmpl},
	})
	require.NoError(t, pUSB.validate())
	assert.Contains(t, string(pUSB.Serialize()), "0xeb1a")
	assert.Contains(t, string(pUSB.Serialize()), "0x2821")

	nlCall := linuxTarget.SyscallMap["sendmsg$nl_route_sched"]
	require.NotNil(t, nlCall)
	nlTmpl := &CallTemplate{
		ID:     "nl-nested-unions",
		Intent: "switch outer/inner netlink unions without detaching ResultArgs",
		Steps: []TemplateStep{
			{
				Syscall:             nlCall,
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
				Fields: []FieldConstraint{
					{Field: "newqdisc"},
					{Field: "tca_kind", StrVal: "fq_codel"},
				},
			},
		},
	}
	for range 25 {
		pNL, _ := linuxTarget.GenerateGuided(rs, 4, linuxCT, nil, &PatchGuidance{
			Templates: []*CallTemplate{nlTmpl},
		})
		require.NoError(t, pNL.validate())
	}
}

func TestTemplateBufferSandboxAndEnumSafety(t *testing.T) {
	// Enum BufferString must reject unlisted values and accept listed ones.
	enumStr := &BufferType{Kind: BufferString, Values: []string{"ext4\x00", "btrfs\x00"}}
	_, ok := formatBufferConstraint(enumStr, "ocfs2")
	assert.False(t, ok)
	got, ok := formatBufferConstraint(enumStr, "ext4")
	require.True(t, ok)
	assert.Equal(t, []byte("ext4\x00"), got)

	// Enum BufferGlob must reject arbitrary host paths not in Values.
	enumGlob := &BufferType{Kind: BufferGlob, Values: []string{"/sys/kernel/notes\x00"}}
	_, ok = formatBufferConstraint(enumGlob, "/sys/power/state")
	assert.False(t, ok)
	gotGlob, ok := formatBufferConstraint(enumGlob, "/sys/kernel/notes")
	require.True(t, ok)
	assert.Equal(t, []byte("/sys/kernel/notes\x00"), gotGlob)

	// Open BufferGlob / BufferFilename must reject sandbox-escaping paths.
	openGlob := &BufferType{Kind: BufferGlob, TypeCommon: TypeCommon{IsVarlen: true}}
	_, ok = formatBufferConstraint(openGlob, "/sys/power/state")
	assert.False(t, ok)
	_, ok = formatBufferConstraint(openGlob, "../escape")
	assert.False(t, ok)
	relGlob, ok := formatBufferConstraint(openGlob, "./sub/file0")
	require.True(t, ok)
	assert.Equal(t, []byte("./sub/file0\x00"), relGlob)

	// Varlen blobs must be capped at maxBlobLen.
	blobType := &BufferType{Kind: BufferBlobRand, TypeCommon: TypeCommon{IsVarlen: true}}
	oversized := strings.Repeat("A", int(maxBlobLen)+4096)
	capped, ok := formatBufferConstraint(blobType, oversized)
	require.True(t, ok)
	assert.Len(t, capped, int(maxBlobLen))
}

func TestTemplateMultiVmaAndDirOutVmaSafety(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	ct := target.DefaultChoiceTable()

	mremapCall := target.SyscallMap["mremap"]
	require.NotNil(t, mremapCall)
	mremapTmpl := &CallTemplate{
		ID:     "mmap-mremap",
		Intent: "wire only first input VMA on mremap",
		Steps: []TemplateStep{
			{
				Syscall:             target.SyscallMap["mmap"],
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
			{
				Syscall:             mremapCall,
				UseResourceFromStep: -1,
				UseVmaFromStep:      0,
			},
		},
	}
	rs := rand.NewSource(77)
	for range 30 {
		p, _ := target.GenerateGuided(rs, 2, ct, nil, &PatchGuidance{Templates: []*CallTemplate{mremapTmpl}})
		require.NoError(t, p.validate())
		if len(p.Calls) == 2 && p.Calls[0].Meta.Name == "mmap" && p.Calls[1].Meta.Name == "mremap" {
			mmapAddr := p.Calls[0].Args[0].(*PointerArg).Address
			mremapOld := p.Calls[1].Args[0].(*PointerArg).Address
			assert.Equal(t, mmapAddr, mremapOld)
		}
	}

	// DirOut VMA must never be overwritten by wireCallVmaFrom.
	srcProg, err := target.Deserialize([]byte(
		"mmap(&(0x7f0000002000/0x2000)=nil, 0x2000, 0x3, 0x32, 0xffffffffffffffff, 0x0)\n",
	), Strict)
	require.NoError(t, err)
	vmaType := srcProg.Calls[0].Args[0].Type()
	outPtr := MakeVmaPointerArg(vmaType, DirOut, 0x1000, 0x1000)
	dstCall := &Call{
		Meta: &Syscall{Args: []Field{{Name: "vma", Type: vmaType, HasDirection: true, Direction: DirOut}}},
		Args: []Arg{outPtr},
	}
	wireCallVmaFrom(target, dstCall, srcProg.Calls[0])
	assert.Equal(t, uint64(0x1000), outPtr.Address, "DirOut VMA must remain untouched")
}

func TestTemplateRestrictedChoiceTableAndNoGenerate(t *testing.T) {
	target := initTargetTest(t, "test", "64")
	callRes0 := target.SyscallMap["test$res0"]
	callRes1 := target.SyscallMap["test$res1"]
	callInt := target.SyscallMap["test$int"]
	callStr := target.SyscallMap["test$str0"]
	callNoGen := target.SyscallMap["serialize3"]
	require.NotNil(t, callNoGen)

	// Build a restricted ChoiceTable allowing ONLY callRes0 and callInt (excluding callStr and callRes1).
	restrictedEnabled := map[*Syscall]bool{
		callRes0:  true,
		callInt:   true,
		callNoGen: true,
	}
	restrictedCT := target.BuildChoiceTable(nil, restrictedEnabled)

	// Corpus contains programs with excluded callStr/callRes1 AND a NoGenerate donor at index 25 (> 16).
	excludedProg, err := target.Deserialize([]byte("test$str0(&AUTO='hello\\x00')\n"), Strict)
	require.NoError(t, err)
	intProg, err := target.Deserialize([]byte("test$int(0x1, 0x2, 0x3, 0x4, 0x5)\n"), Strict)
	require.NoError(t, err)
	noGenDonor := target.GenSampleProg(callNoGen, rand.NewSource(1), restrictedCT)

	var corpus []*Prog
	for range 25 {
		corpus = append(corpus, excludedProg)
	}
	corpus = append(corpus, noGenDonor)
	for range 4 {
		corpus = append(corpus, intProg)
	}

	tmpl := &CallTemplate{
		ID:     "restricted-nogen",
		Intent: "filter excluded calls and scan full corpus for NoGenerate donor",
		Steps: []TemplateStep{
			{
				Syscall:             callStr, // excluded -> must be skipped
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
			{
				Syscall:             callInt,
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
			{
				Syscall:             callNoGen,
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
		},
	}

	rs := rand.NewSource(909)
	sawNoGenDonor := false
	for range 40 {
		p, _ := target.GenerateGuided(rs, 6, restrictedCT, corpus, &PatchGuidance{
			Templates: []*CallTemplate{tmpl},
		})
		require.NoError(t, p.validate())
		for _, c := range p.Calls {
			assert.NotEqual(t, callStr, c.Meta, "excluded call must never appear in guided program")
			assert.NotEqual(t, callRes1, c.Meta, "excluded call must never appear in guided program")
			if c.Meta == callNoGen {
				sawNoGenDonor = true
			}
		}
	}
	assert.True(t, sawNoGenDonor, "expected full-corpus scan (>16 items) to find NoGenerate donor")

	// When corpus is non-empty and has NO NoGenerate donor, NoGenerate step must be skipped cleanly.
	noDonorCorpus := []*Prog{intProg}
	onlyNoGenTmpl := &CallTemplate{
		ID:     "missing-nogen",
		Intent: "skip missing NoGenerate donor when corpus is non-empty",
		Steps: []TemplateStep{
			{Syscall: callNoGen, UseResourceFromStep: -1, UseVmaFromStep: -1},
		},
	}
	pSkip, usedSkip := target.GenerateGuided(rs, 4, restrictedCT, noDonorCorpus, &PatchGuidance{
		Templates: []*CallTemplate{onlyNoGenTmpl},
	})
	require.NoError(t, pSkip.validate())
	assert.Nil(t, usedSkip, "tmpl must be nil when 0 template steps were instantiated")
	for _, c := range pSkip.Calls {
		assert.NotEqual(t, callNoGen, c.Meta)
	}
}

func TestTemplateHugeVmaAndResourceWiring(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)

	mmapCall := target.SyscallMap["mmap"]
	madviseCall := target.SyscallMap["madvise"]
	uffdReg := target.SyscallMap["ioctl$UFFDIO_REGISTER"]
	uffdMove := target.SyscallMap["ioctl$UFFDIO_MOVE"]
	uffdCreate := target.SyscallMap["userfaultfd"]
	uffdAPI := target.SyscallMap["ioctl$UFFDIO_API"]
	require.NotNil(t, mmapCall)
	require.NotNil(t, madviseCall)
	require.NotNil(t, uffdReg)
	require.NotNil(t, uffdMove)

	ct := target.BuildChoiceTable(nil, map[*Syscall]bool{
		mmapCall:    true,
		madviseCall: true,
		uffdReg:     true,
		uffdMove:    true,
		uffdCreate:  true,
		uffdAPI:     true,
	})

	protRW := target.ConstMap["PROT_READ"] | target.ConstMap["PROT_WRITE"]
	mapPrivAnon := target.ConstMap["MAP_PRIVATE"] | target.ConstMap["MAP_ANONYMOUS"]
	madvHuge := target.ConstMap["MADV_HUGEPAGE"]
	uffdMissing := target.ConstMap["UFFDIO_REGISTER_MODE_MISSING"]

	hugeTmpl := &CallTemplate{
		ID:     "uffd-move-huge-pmd",
		Intent: "2MB THP move",
		Steps: []TemplateStep{
			{
				Syscall: mmapCall,
				Fields: []FieldConstraint{
					{Field: "len", IntVal: 0x200000, HasInt: true},
					{Field: "prot", IntVal: protRW, MaskSet: protRW, HasInt: true},
					{Field: "flags", IntVal: mapPrivAnon, HasInt: true},
				},
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
			{
				Syscall: madviseCall,
				Fields: []FieldConstraint{
					{Field: "advice", IntVal: madvHuge, HasInt: true},
				},
				UseResourceFromStep: -1,
				UseVmaFromStep:      0,
			},
			{
				Syscall: uffdReg,
				Fields: []FieldConstraint{
					{Field: "mode", IntVal: uffdMissing, MaskSet: uffdMissing, HasInt: true},
				},
				UseResourceFromStep: -1,
				UseVmaFromStep:      0,
			},
			{
				Syscall: uffdMove,
				Fields: []FieldConstraint{
					{Field: "len", IntVal: 0x200000, HasInt: true},
				},
				UseResourceFromStep: 2,
				UseVmaFromStep:      0,
			},
		},
	}

	rs := rand.NewSource(4242)
	sharedUffdCount := 0
	for range 15 {
		p, used := target.GenerateGuided(rs, 16, ct, nil, &PatchGuidance{Templates: []*CallTemplate{hugeTmpl}})
		require.NoError(t, p.validate())
		require.Equal(t, hugeTmpl, used)

		var mmap0 *Call
		for _, c := range p.Calls {
			if c.Meta == mmapCall && c.Args[0].(*PointerArg).VmaSize == 0x200000 {
				mmap0 = c
				break
			}
		}
		require.NotNil(t, mmap0)

		pa0 := mmap0.Args[0].(*PointerArg)
		assert.Equal(t, uint64(0x200000), pa0.VmaSize)
		assert.Equal(t, uint64(0), pa0.Address%0x200000, "2MB mmap must be 2MB aligned")
		assert.Equal(t, uint64(0x200000), mmap0.Args[1].(*ConstArg).Val)
		assert.Nil(t, mmap0.Args[4].(*ResultArg).Res, "MAP_ANONYMOUS mmap should use fd=-1")

		var regCall, moveCall *Call
		for _, c := range p.Calls {
			if c.Meta == uffdReg && regCall == nil {
				regRange := c.Args[2].(*PointerArg).Res.(*GroupArg).Inner[0].(*GroupArg)
				if regRange.Inner[0].(*PointerArg).Address == pa0.Address {
					regCall = c
				}
			} else if c.Meta == uffdMove && moveCall == nil {
				mv := c.Args[2].(*PointerArg).Res.(*GroupArg)
				if mv.Inner[0].(*PointerArg).Address == pa0.Address {
					moveCall = c
				}
			}
		}
		require.NotNil(t, regCall)
		require.NotNil(t, moveCall)

		if regFd := regCall.Args[0].(*ResultArg).Res; regFd != nil {
			assert.Equal(t, regFd, moveCall.Args[0].(*ResultArg).Res, "UFFDIO_MOVE must reuse UFFDIO_REGISTER's fd_uffd")
			sharedUffdCount++
		}
		mv := moveCall.Args[2].(*PointerArg).Res.(*GroupArg)
		assert.Equal(t, pa0.Address, mv.Inner[0].(*PointerArg).Address)
		assert.Equal(t, uint64(0x200000), mv.Inner[0].(*PointerArg).VmaSize)
		assert.Equal(t, uint64(0x200000), mv.Inner[2].(*ConstArg).Val)
	}
	assert.GreaterOrEqual(t, sharedUffdCount, 10)
}

func TestTemplateMaxLenClamp(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)

	mmapCall := target.SyscallMap["mmap"]
	ct := target.BuildChoiceTable(nil, map[*Syscall]bool{
		mmapCall: true,
	})
	mapPrivAnon := target.ConstMap["MAP_PRIVATE"] | target.ConstMap["MAP_ANONYMOUS"]

	// Verify extreme uint64 len constraint clamps safely without overflowing.
	maxLenTmpl := &CallTemplate{
		ID:     "max-len-clamp",
		Intent: "clamp huge len safely",
		Steps: []TemplateStep{
			{
				Syscall: mmapCall,
				Fields: []FieldConstraint{
					{Field: "len", IntVal: ^uint64(0), HasInt: true},
					{Field: "flags", IntVal: mapPrivAnon, HasInt: true},
				},
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
		},
	}
	pMax, _ := target.GenerateGuided(
		rand.NewSource(7331), 4, ct, nil, &PatchGuidance{Templates: []*CallTemplate{maxLenTmpl}},
	)
	require.NoError(t, pMax.validate())
}

func TestTemplateBlobHexEscapeAndSkipAnyDonors(t *testing.T) {
	// 1. \xHH escapes in BufferBlobRand / BufferBlobRange decode to raw binary bytes.
	blobType := &BufferType{TypeCommon: TypeCommon{IsVarlen: true}, Kind: BufferBlobRand}
	got, ok := formatBlobConstraint(blobType, `\x05\x00\x11\x00.\x00\x00\x00`)
	require.True(t, ok)
	assert.Equal(t, []byte{0x05, 0x00, 0x11, 0x00, '.', 0x00, 0x00, 0x00}, got)

	// Unknown escape sequences remain literal, while standard escapes (\n/\r/\t/\0/\\) decode.
	plain, ok := formatBlobConstraint(blobType, `plain\qext`)
	require.True(t, ok)
	assert.Equal(t, []byte(`plain\qext`), plain)

	// 2. ANY-squashed corpus donors must be skipped when a step has typed Field constraints.
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	usbConnect := target.SyscallMap["syz_usb_connect"]
	require.NotNil(t, usbConnect)
	ct := target.BuildChoiceTable(nil, map[*Syscall]bool{usbConnect: true})

	anyDonor, err := target.Deserialize([]byte(
		`syz_usb_connect(0x3, 0x2d, &(0x7f0000000000)=ANY=[@ANYBLOB="9f01000083667d104020"], 0x0)`+"\n",
	), NonStrict)
	require.NoError(t, err)
	require.True(t, target.CallContainsAny(anyDonor.Calls[0]))

	usbTmpl := &CallTemplate{
		ID:     "em28xx-typed-usb",
		Intent: "must stamp idVendor/idProduct onto typed descriptor, never ANYBLOB",
		Steps: []TemplateStep{
			{
				Syscall: usbConnect,
				Fields: []FieldConstraint{
					{Field: "idVendor", IntVal: 0xeb1a, HasInt: true},
					{Field: "idProduct", IntVal: 0xe303, HasInt: true},
				},
				UseResourceFromStep: -1,
				UseVmaFromStep:      -1,
			},
		},
	}

	rs := rand.NewSource(9001)
	corpus := []*Prog{anyDonor}
	for range 12 {
		p, used := target.GenerateGuided(rs, 4, ct, corpus, &PatchGuidance{Templates: []*CallTemplate{usbTmpl}})
		require.NoError(t, p.validate())
		require.Equal(t, usbTmpl, used)
		ser := string(p.Serialize())
		assert.Contains(t, ser, "0xeb1a", "idVendor must be stamped on typed descriptor, not lost in ANYBLOB")
		assert.Contains(t, ser, "0xe303", "idProduct must be stamped on typed descriptor, not lost in ANYBLOB")
	}
}

func TestDecodeBlobEscapesControlChars(t *testing.T) {
	// Text-protocol writes like ocfs2_control ("T01\\n") must decode \n/\r/\t/\0/\\
	// even when no \xHH sequence is present in the string.
	assert.Equal(t, []byte("T01\n"), decodeBlobEscapes(`T01\n`))
	assert.Equal(t, []byte("a\x00b\tc\rd\\A"), decodeBlobEscapes(`a\0b\tc\rd\\\x41`))
	assert.Equal(t, []byte("plain text"), decodeBlobEscapes("plain text"))
}

func TestApplyTemplatePreservesInsertedCallsOnFullProg(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	getpid := target.SyscallMap["getpid"]
	socketInet := target.SyscallMap["socket$inet"]
	closeCall := target.SyscallMap["close"]
	require.NotNil(t, getpid)
	require.NotNil(t, socketInet)
	require.NotNil(t, closeCall)
	ct := target.BuildChoiceTable(nil, map[*Syscall]bool{
		getpid:     true,
		socketInet: true,
		closeCall:  true,
	})

	tmpl := &CallTemplate{
		ID:     "inet-open-close",
		Intent: "must survive trimToNCalls even when base prog is already at ncalls",
		Steps: []TemplateStep{
			{Syscall: socketInet, UseResourceFromStep: -1, UseVmaFromStep: -1},
			{Syscall: closeCall, UseResourceFromStep: 0, UseVmaFromStep: -1},
		},
	}
	baseText := strings.Repeat("getpid()\n", 10)
	baseProg, err := target.Deserialize([]byte(baseText), Strict)
	require.NoError(t, err)
	require.Len(t, baseProg.Calls, 10)

	rs := rand.NewSource(42)
	opts := DefaultMutateOpts
	opts.ExpectedIterations = 1
	opts.ApplyTemplateWeight = 100000
	opts.Guidance = &PatchGuidance{Templates: []*CallTemplate{tmpl}}

	applied := 0
	for range 20 {
		p := baseProg.Clone()
		var used *CallTemplate
		opts.UsedTemplate = &used
		p.MutateWithOpts(rs, 10, ct, nil, nil, opts)
		require.NoError(t, p.validate())
		if used == tmpl {
			applied++
			ser := string(p.Serialize())
			assert.Contains(t, ser, "socket$inet(", "inserted template must not be trimmed off the tail")
			assert.Contains(t, ser, "close(", "inserted template tail step must survive")
		}
	}
	assert.Greater(t, applied, 10, "applyTemplate should succeed on full-length corpus programs")
}

func TestLenTypeResizesBufferAndPreciseResourceCompat(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)

	// 1. Non-VMA LenType constraint on write.count must resize the buffer to 80 bytes.
	openCall := target.SyscallMap["openat"]
	writeCall := target.SyscallMap["write"]
	require.NotNil(t, openCall)
	require.NotNil(t, writeCall)
	ct := target.BuildChoiceTable(nil, map[*Syscall]bool{openCall: true, writeCall: true})

	tmpl := &CallTemplate{
		ID:     "write-exact-len",
		Intent: "LenType count=80 must resize data buffer before assignSizesCall",
		Steps: []TemplateStep{
			{Syscall: openCall, UseResourceFromStep: -1, UseVmaFromStep: -1},
			{
				Syscall:             writeCall,
				Fields:              []FieldConstraint{{Field: "count", IntVal: 80, HasInt: true}},
				UseResourceFromStep: 0,
				UseVmaFromStep:      -1,
			},
		},
	}
	p, used := target.GenerateGuided(rand.NewSource(7), 6, ct, nil, &PatchGuidance{Templates: []*CallTemplate{tmpl}})
	require.NoError(t, p.validate())
	require.Equal(t, tmpl, used)
	foundWrite80 := false
	for _, c := range p.Calls {
		if c.Meta == writeCall {
			if ca, ok := c.Args[2].(*ConstArg); ok && ca.Val == 80 {
				foundWrite80 = true
			}
		}
	}
	assert.True(t, foundWrite80, "write count=80 must survive assignSizesCall; got:\n%s", p.Serialize())

	// 2. Precise resource compatibility: plain fd must NOT wire into specialized fd_uffd,
	// whereas fd_uffd MUST wire into both fd_uffd and generic fd (close).
	uffdCall := target.SyscallMap["userfaultfd"]
	regCall := target.SyscallMap["ioctl$UFFDIO_REGISTER"]
	closeCall := target.SyscallMap["close"]
	require.NotNil(t, uffdCall)
	require.NotNil(t, regCall)
	require.NotNil(t, closeCall)

	plainFd := MakeResultArg(openCall.Ret, DirOut, nil, 0)
	uffdRes := MakeResultArg(uffdCall.Ret, DirOut, nil, 0)
	regFdType := regCall.Args[0].Type.(*ResourceType)
	closeFdType := closeCall.Args[0].Type.(*ResourceType)

	assert.Empty(t, compatibleResources(regFdType, []*ResultArg{plainFd}),
		"plain fd must not downcast into specialized fd_uffd")
	assert.Equal(t, []*ResultArg{uffdRes}, compatibleResources(regFdType, []*ResultArg{plainFd, uffdRes}))
	assert.Equal(t, []*ResultArg{plainFd, uffdRes},
		compatibleResources(closeFdType, []*ResultArg{plainFd, uffdRes}))
}

func TestResolveConstExprStripsQuotes(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)

	val, isOr, err := ResolveConstExpr(target, `"0x52"`)
	require.NoError(t, err)
	assert.Equal(t, uint64(0x52), val)
	assert.False(t, isOr)

	val, isOr, err = ResolveConstExpr(target, `"PROT_READ" | 'PROT_WRITE'`)
	require.NoError(t, err)
	assert.Equal(t, target.ConstMap["PROT_READ"]|target.ConstMap["PROT_WRITE"], val)
	assert.True(t, isOr)
}

func TestGenerateGuidedKeepsSendmsgAsyncUnderTightBudget(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	ct := target.DefaultChoiceTable()

	udpCall := target.SyscallMap["socket$inet_udp"]
	addTun := target.SyscallMap["ioctl$sock_ipv4_tunnel_SIOCADDTUNNEL"]
	nlSock := target.SyscallMap["socket$netlink"]
	nlSend := target.SyscallMap["sendmsg$netlink"]
	delTun := target.SyscallMap["ioctl$sock_ipv4_tunnel_SIOCDELTUNNEL"]
	require.NotNil(t, udpCall)
	require.NotNil(t, addTun)
	require.NotNil(t, nlSock)
	require.NotNil(t, nlSend)
	require.NotNil(t, delTun)

	tmpl := &CallTemplate{
		ID:     "race-netconf-dump-vs-tunnel-del",
		Intent: "race netlink sendmsg against tunnel delete",
		Steps: []TemplateStep{
			{Syscall: udpCall, UseResourceFromStep: -1, UseVmaFromStep: -1},
			{Syscall: addTun, UseResourceFromStep: 0, UseVmaFromStep: -1},
			{Syscall: nlSock, UseResourceFromStep: -1, UseVmaFromStep: -1},
			{Syscall: nlSend, UseResourceFromStep: 2, UseVmaFromStep: -1, Async: true},
			{Syscall: delTun, UseResourceFromStep: 0, UseVmaFromStep: -1},
		},
	}
	guidance := &PatchGuidance{Templates: []*CallTemplate{tmpl}}
	rs := rand.NewSource(42)
	sawBoth := 0
	for range 20 {
		p, used := target.GenerateGuided(rs, 10, ct, nil, guidance)
		require.NotNil(t, p)
		require.Equal(t, tmpl, used)
		require.NoError(t, p.validate())
		assert.LessOrEqual(t, len(p.Calls), 10)
		hasAsyncSend, hasDel := false, false
		for _, c := range p.Calls {
			if c.Meta == nlSend && c.Props.Async {
				hasAsyncSend = true
			}
			if c.Meta == delTun {
				hasDel = true
			}
		}
		if hasAsyncSend && hasDel {
			sawBoth++
		}
	}
	assert.GreaterOrEqual(t, sawBoth, 15,
		"sendmsg$netlink(async) and trailing teardown must survive tight call budgets")
}

func TestTemplateNoGenerateEmptyCorpusAndOverflowSafety(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	rs := rand.NewSource(99)

	// 1. [no_generate] syscall must NOT be generated from scratch when corpus is empty.
	mountCall := target.SyscallMap["syz_mount_image$ext4"]
	require.NotNil(t, mountCall)
	require.True(t, mountCall.Attrs.NoGenerate)
	getpid := target.SyscallMap["getpid"]
	ct := target.BuildChoiceTable(nil, map[*Syscall]bool{getpid: true})
	gNoGen := &PatchGuidance{Templates: []*CallTemplate{{
		ID: "nogen-only",
		Steps: []TemplateStep{{
			Syscall:             mountCall,
			UseResourceFromStep: -1,
			UseVmaFromStep:      -1,
			Fields:              []FieldConstraint{{Field: "size", IntVal: ^uint64(0), HasInt: true}},
		}},
	}}}
	p, used := target.GenerateGuided(rs, 10, ct, nil, gNoGen)
	require.NotNil(t, p)
	assert.Nil(t, used, "NoGenerate syscall with empty corpus must not be instantiated")
	for _, c := range p.Calls {
		assert.NotEqual(t, mountCall, c.Meta)
	}

	// 2. StrVal + LenType on the same buffer must coalesce without clobbering StrVal or overflowing uint64.
	writeCall := target.SyscallMap["write"]
	require.NotNil(t, writeCall)
	ctWrite := target.BuildChoiceTable(nil, map[*Syscall]bool{writeCall: true, getpid: true})
	gBuf := &PatchGuidance{Templates: []*CallTemplate{{
		ID: "write-str-and-len",
		Steps: []TemplateStep{{
			Syscall:             writeCall,
			UseResourceFromStep: -1,
			UseVmaFromStep:      -1,
			Fields: []FieldConstraint{
				{Field: "buf", StrVal: "HELLO"},
				{Field: "count", IntVal: 16, HasInt: true},
			},
		}},
	}}}
	p2, used2 := target.GenerateGuided(rs, 8, ctWrite, nil, gBuf)
	require.NotNil(t, p2)
	require.NotNil(t, used2)
	require.NoError(t, p2.validate())
	var sawHello bool
	for _, c := range p2.Calls {
		if c.Meta != writeCall {
			continue
		}
		if ptr, ok := c.Args[1].(*PointerArg); ok && ptr.Res != nil {
			if da, ok := ptr.Res.(*DataArg); ok && len(da.Data()) == 16 && string(da.Data()[:5]) == "HELLO" {
				sawHello = true
			}
		}
	}
	assert.True(t, sawHello, "expected write buf to keep StrVal prefix and LenType size 16")

	// 3. MutateWithOpts with only ApplyTemplateWeight > 0 and nil guidance must terminate cleanly.
	pMut := target.Generate(rs, 4, ctWrite)
	pMut.MutateWithOpts(rs, 8, ctWrite, nil, nil, MutateOpts{
		ExpectedIterations:  2,
		ApplyTemplateWeight: 100,
	})
	require.NoError(t, pMut.validate())
}
