package proof

import (
	"context"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// paceProject and paceMail are what the times of these tests are kept by.
const paceProject, paceMail = "project", identity.WayEmailCode

// paceOf returns a pace that has seen sends of these lengths.
func paceOf(tookMs ...int64) *pace {
	p := &pace{}
	for _, took := range tookMs {
		p.saw(paceProject, paceMail, took)
	}
	return p
}

// pacePicks returns the different times a pace gives, the shortest first. It asks so often that none is left out.
func pacePicks(p *pace) []int64 {
	var picks []int64
	for range 100 * paceKeeps {
		picks = append(picks, p.pick(paceProject, paceMail))
	}
	slices.Sort(picks)
	return slices.Compact(picks)
}

func TestPaceKeepsTheLastSends(t *testing.T) {
	t.Parallel()
	upTo := func(first, last int64) []int64 {
		var all []int64
		for took := first; took <= last; took++ {
			all = append(all, took)
		}
		return all
	}

	for name, tt := range map[string]struct {
		took []int64
		want []int64
	}{
		"none":                       {want: []int64{0}},
		"the first one":              {took: []int64{40}, want: []int64{40}},
		"a few":                      {took: []int64{40, 10, 30}, want: []int64{10, 30, 40}},
		"as many as there is room":   {took: upTo(1, 32), want: upTo(1, 32)},
		"one more ends the first":    {took: upTo(1, 33), want: upTo(2, 33)},
		"many more leave the latest": {took: upTo(1, 100), want: upTo(69, 100)},
		"zero is left out":           {took: []int64{0, 40, 0}, want: []int64{40}},
		"less than zero is too":      {took: []int64{-5, 40, -5}, want: []int64{40}},
		"zero alone is none":         {took: []int64{0}, want: []int64{0}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, pacePicks(paceOf(tt.took...)))
		})
	}

	t.Run("many at once", func(t *testing.T) {
		t.Parallel()
		p := &pace{}
		ready := make(chan struct{})
		var wg sync.WaitGroup
		for took := range int64(100) {
			wg.Go(func() {
				<-ready
				p.saw(paceProject, paceMail, took+1)
				p.pick(paceProject, paceMail)
			})
		}
		close(ready)
		wg.Wait()

		kept := p.took[paceKey{paceProject, paceMail}].took[:]
		slices.Sort(kept)
		assert.Len(t, slices.Compact(slices.Clone(kept)), paceKeeps, "each took a place of its own")
		assert.Positive(t, kept[0])
		assert.LessOrEqual(t, kept[paceKeeps-1], int64(100))
	})
}

func TestPaceWaitsAsLongAsASend(t *testing.T) {
	t.Parallel()
	const began = int64(1_800_000_000_000)

	for name, tt := range map[string]struct {
		took  []int64
		soFar int64
		want  int64
	}{
		"shorter so far":        {took: []int64{300}, soFar: 100, want: 200},
		"nothing done yet":      {took: []int64{300}, want: 300},
		"exactly as long":       {took: []int64{300}, soFar: 300},
		"already longer":        {took: []int64{300}, soFar: 5000},
		"nothing kept":          {soFar: 100},
		"only what is no send":  {took: []int64{0}, soFar: 100},
		"as long as the latest": {took: slices.Concat([]int64{9000}, slices.Repeat([]int64{300}, 32)), soFar: 50, want: 250},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := paceOf(tt.took...)
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				require.NoError(t, p.wait(t.Context(), paceProject, paceMail, began, began+tt.soFar))
				assert.Equal(t, tt.want, time.Since(start).Milliseconds())
			})
		})
	}

	t.Run("one of several", func(t *testing.T) {
		t.Parallel()
		p := paceOf(200, 300)
		synctest.Test(t, func(t *testing.T) {
			var waited []int64
			for range 200 {
				start := time.Now()
				require.NoError(t, p.wait(t.Context(), paceProject, paceMail, began, began+100))
				waited = append(waited, time.Since(start).Milliseconds())
			}
			slices.Sort(waited)
			assert.Equal(t, []int64{100, 200}, slices.Compact(waited))
		})
	})

	t.Run("the caller hangs up", func(t *testing.T) {
		t.Parallel()
		p := paceOf(60_000)
		synctest.Test(t, func(t *testing.T) {
			ctx, hangUp := context.WithTimeout(t.Context(), time.Second)
			defer hangUp()
			start := time.Now()
			require.ErrorIs(t, p.wait(ctx, paceProject, paceMail, began, began), context.DeadlineExceeded)
			assert.Equal(t, time.Second, time.Since(start))
		})
	})
}

// Another project has another relay, and a text is slower than a mail.
func TestPaceKeepsTimesApart(t *testing.T) {
	t.Parallel()
	const another = "another project"
	p := paceOf(40)
	p.saw(another, paceMail, 900)
	p.saw(paceProject, identity.WayPhoneCode, 5000)
	for range 100 {
		assert.EqualValues(t, 40, p.pick(paceProject, paceMail))
		assert.EqualValues(t, 900, p.pick(another, paceMail))
		assert.EqualValues(t, 5000, p.pick(paceProject, identity.WayPhoneCode))
		assert.EqualValues(t, 5000, p.pick(another, identity.WayPhoneCode), "one that has none goes by the others'")
		assert.Contains(t, []int64{40, 900}, p.pick("a new project", paceMail))
	}
	assert.Zero(t, p.pick(paceProject, paceSignUp))

	assert.True(t, p.knows(paceProject, paceMail))
	assert.False(t, p.knows(another, identity.WayPhoneCode), "the others' are not its own")
	assert.False(t, p.knows(paceProject, paceSignUp))
}
