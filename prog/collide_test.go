// Copyright 2021 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"math/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssignRandomAsync(t *testing.T) {
	tests := []struct {
		os    string
		arch  string
		orig  string
		check func(*Prog) bool
	}{
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
write(r0, &AUTO="01010101", 0x4)
read(r0, &AUTO=""/4, 0x4)
close(r0)
`,
			func(p *Prog) bool {
				return !p.Calls[0].Props.Async
			},
		},
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
nanosleep(&AUTO={0x0,0x4C4B40}, &AUTO={0,0})
write(r0, &AUTO="01010101", 0x4)
read(r0, &AUTO=""/4, 0x4)
close(r0)
`,
			func(p *Prog) bool {
				return !p.Calls[0].Props.Async || !p.Calls[1].Props.Async
			},
		},
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
r3 = dup(r2)
r4 = dup(r3)
`,
			func(p *Prog) bool {
				for _, call := range p.Calls[0 : len(p.Calls)-1] {
					if call.Props.Async {
						return false
					}
				}
				return true
			},
		},
	}
	_, rs, iters := initTest(t)
	r := rand.New(rs)
	anyAsync := false
	for _, test := range tests {
		target, err := GetTarget(test.os, test.arch)
		if err != nil {
			t.Fatal(err)
		}
		p, err := target.Deserialize([]byte(test.orig), Strict)
		if err != nil {
			t.Fatal(err)
		}
		for range iters {
			collided := AssignRandomAsync(p, r)
			if !test.check(collided) {
				t.Fatalf("bad async assignment:\n%s", collided.Serialize())
			}
			for _, call := range collided.Calls {
				anyAsync = anyAsync || call.Props.Async
			}
		}
	}
	if !anyAsync {
		t.Fatalf("not a single async was assigned")
	}
}

func TestDoubleExecCollide(t *testing.T) {
	tests := []struct {
		os         string
		arch       string
		orig       string
		duplicated string
		shouldFail bool
	}{
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
r3 = dup(r2)
r4 = dup(r2)
r5 = dup(r3)
`,
			`r0 = openat(0xffffffffffffff9c, &(0x7f0000000040)='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
r3 = dup(r2)
dup(r2)
dup(r3)
openat(0xffffffffffffff9c, &(0x7f0000000040)='./file1\x00', 0x42, 0x1ff)
dup(r0)
dup(r1)
dup(r2)
dup(r2)
dup(r3)
`,
			false,
		},
	}
	_, rs, iters := initTest(t)
	r := rand.New(rs)
	for _, test := range tests {
		target, err := GetTarget(test.os, test.arch)
		if err != nil {
			t.Fatal(err)
		}
		p, err := target.Deserialize([]byte(test.orig), Strict)
		if err != nil {
			t.Fatal(err)
		}
		for range iters {
			collided, err := DoubleExecCollide(p, r)
			if test.shouldFail && err == nil {
				t.Fatalf("expected to fail, but it hasn't")
			} else if !test.shouldFail && err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if test.duplicated != "" {
				woProps := collided.Clone()
				for _, c := range woProps.Calls {
					c.Props = CallProps{}
				}
				serialized := string(woProps.Serialize())
				if serialized != test.duplicated {
					t.Fatalf("expected:%s\ngot:%s", test.duplicated, serialized)
				}
			}
			// TODO: also test the `async` assignment.
		}
	}
}

func TestDupCallCollide(t *testing.T) {
	tests := []struct {
		os   string
		arch string
		orig string
		rets []string
	}{
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
dup(r2)
`,
			[]string{
				`r0 = openat(0xffffffffffffff9c, &(0x7f0000000040)='./file1\x00', 0x42, 0x1ff)
dup(r0) (async)
r1 = dup(r0)
r2 = dup(r1)
dup(r2)
`,
				`r0 = openat(0xffffffffffffff9c, &(0x7f0000000040)='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
dup(r2) (async)
dup(r2)
`,
			},
		},
	}
	_, rs, iters := initTest(t)
	// Let's save resources -- we don't need that many for these small tests.
	iters = min(iters, 100)
	r := rand.New(rs)
	for _, test := range tests {
		target, err := GetTarget(test.os, test.arch)
		if err != nil {
			t.Fatal(err)
		}
		p, err := target.Deserialize([]byte(test.orig), Strict)
		if err != nil {
			t.Fatal(err)
		}
		detected := map[string]struct{}{}
		for range iters {
			collided, err := DupCallCollide(p, r)
			assert.NoError(t, err)
			detected[string(collided.Serialize())] = struct{}{}
		}
		for _, variant := range test.rets {
			_, exists := detected[variant]
			assert.True(t, exists)
		}
	}
}

func TestSetupRaceCollideLifecycle(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	rnd := rand.New(rand.NewSource(1))

	t.Run("fd_setup_and_close_synthesis", func(t *testing.T) {
		p, err := target.Deserialize([]byte(`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
fallocate(r0, 0x0, 0x0, 0x1000)
write(r0, &AUTO="01010101", 0x4)
`), Strict)
		require.NoError(t, err)

		sawClose, sawUnrolled := false, false
		for range 100 {
			collided, err := SetupRaceCollide(p, rnd, nil)
			require.NoError(t, err)
			require.NoError(t, collided.validate())
			// First openat in setup must remain synchronous.
			assert.False(t, collided.Calls[0].Props.Async)
			for _, c := range collided.Calls {
				if c.Meta.Name == "close" {
					sawClose = true
				}
			}
			if len(collided.Calls) >= 8 {
				sawUnrolled = true
			}
		}
		assert.True(t, sawClose, "expected synthesized close() destructor")
		assert.True(t, sawUnrolled, "expected multi-trial lifecycle unrolling")
	})

	t.Run("vma_setup_and_munmap_synthesis", func(t *testing.T) {
		p, err := target.Deserialize([]byte(`mmap(&(0x7f0000001000/0x4000)=nil, 0x4000, 0x3, 0x32, 0xffffffffffffffff, 0x0)
madvise(&(0x7f0000001000/0x4000)=nil, 0x4000, 0x4)
`), Strict)
		require.NoError(t, err)

		sawPartialMunmap, sawFullMunmap := false, false
		for range 100 {
			collided, err := SetupRaceCollide(p, rnd, nil)
			require.NoError(t, err)
			require.NoError(t, collided.validate())
			assert.False(t, collided.Calls[0].Props.Async, "mmap setup must remain synchronous")
			for _, c := range collided.Calls {
				if c.Meta.Name == "munmap" {
					switch c.Args[1].(*ConstArg).Val {
					case 0x1000:
						sawPartialMunmap = true
					case 0x4000:
						sawFullMunmap = true
					}
				}
			}
		}
		assert.True(t, sawPartialMunmap, "expected partial VMA-splitting munmap")
		assert.True(t, sawFullMunmap, "expected full-range munmap")
	})
}

func TestSetupRaceCollideRandomLinux(t *testing.T) {
	target, err := GetTarget("linux", "amd64")
	require.NoError(t, err)
	rs := rand.NewSource(42)
	rnd := rand.New(rs)
	ct := target.DefaultChoiceTable()

	succeeded := 0
	for range 300 {
		p := target.Generate(rs, 8, ct)
		// Ensure pre-existing FailNth never conflicts with Rerun.
		if len(p.Calls) > 0 {
			p.Calls[0].Props.FailNth = 3
		}
		collided, err := SetupRaceCollide(p, rnd, nil)
		if err != nil {
			continue
		}
		require.NoError(t, collided.validate())
		assert.LessOrEqual(t, len(collided.Calls), MaxCalls)
		succeeded++
	}
	assert.Greater(t, succeeded, 250)
}
