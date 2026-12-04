package service

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

const (
	testCooldown        = time.Second
	cooldownTestProject = "project-a"
)

func TestKeyCooldown_AdmitsOncePerWindow(t *testing.T) {
	c := newKeyCooldown(0)
	assert.True(t, c.allow(cooldownTestProject, "a", testCooldown, 0))
	assert.False(t, c.allow(cooldownTestProject, "a", testCooldown, 999))
	assert.True(t, c.allow(cooldownTestProject, "b", testCooldown, 999), "keys are paced apart")
	assert.True(t, c.allow(cooldownTestProject, "a", testCooldown, 1000))
}

// Each caller brings its own cooldown, so one key can be paced differently for
// two callers, and a cooldown of zero admits everything.
func TestKeyCooldown_TheCallerChoosesTheCooldown(t *testing.T) {
	c := newKeyCooldown(0)
	assert.True(t, c.allow(cooldownTestProject, "a", 10*testCooldown, 0))
	assert.False(t, c.allow(cooldownTestProject, "a", 10*testCooldown, 5000), "inside the long cooldown")
	assert.True(t, c.allow(cooldownTestProject, "a", testCooldown, 5000), "outside the short one")
	assert.True(t, c.allow(cooldownTestProject, "a", 0, 5001), "a cooldown of zero is off")
	assert.True(t, c.allow(cooldownTestProject, "a", -testCooldown, 5002), "so is a negative one")
}

// An event that counts against several keys is admitted only when none of
// them is cooling down, and a refusal spends none.
func TestKeyCooldown_AllowAllSpendsNoKeyOnARefusal(t *testing.T) {
	c := newKeyCooldown(0)
	assert.True(t, c.allow(cooldownTestProject, "address", testCooldown, 0))
	assert.False(t, c.allowAll(cooldownTestProject, 500, testCooldown, "account", "address"), "the address is cooling down")
	assert.True(t, c.allow(cooldownTestProject, "account", testCooldown, 600), "the refused event did not spend the account's key")
	assert.False(t, c.allowAll(cooldownTestProject, 700, testCooldown, "", "account"), "an empty key is not counted, the other is")
	assert.True(t, c.allowAll(cooldownTestProject, 1600, testCooldown, "account", "address"))
	assert.False(t, c.allow(cooldownTestProject, "address", testCooldown, 1700))
	assert.False(t, c.allow(cooldownTestProject, "account", testCooldown, 1700))
}

// Each window holds its key for its own time: an event is admitted only when
// every window is open, a refusal spends none, and a window with no cooldown
// holds nothing.
func TestKeyCooldown_EachWindowHoldsItsKeyForItsOwnTime(t *testing.T) {
	c := newKeyCooldown(0)
	project := func(cooldown time.Duration) cooldownWindow { return cooldownWindow{key: "project", cooldown: cooldown} }
	floor := cooldownWindow{key: "address", cooldown: testCooldown}

	assert.True(t, c.allowWindows(cooldownTestProject, 0, project(10*testCooldown), floor))
	assert.False(t, c.allowWindows(cooldownTestProject, 500, cooldownWindow{key: "other", cooldown: 10 * testCooldown}, floor), "the floor holds it")
	assert.True(t, c.allow(cooldownTestProject, "other", testCooldown, 600), "the refused event spent no key")
	assert.False(t, c.allowWindows(cooldownTestProject, 2000, project(10*testCooldown), cooldownWindow{key: "address2", cooldown: testCooldown}), "the project's longer wait holds it")
	assert.True(t, c.allowWindows(cooldownTestProject, 2100, project(testCooldown), cooldownWindow{key: "address3", cooldown: testCooldown}), "a shorter wait for the same key has passed")
	assert.True(t, c.allowWindows(cooldownTestProject, 2200, project(0)), "a window with no cooldown holds nothing")
	assert.True(t, c.allowWindows(cooldownTestProject, 2300, project(0)), "and records nothing")
}

// The tracker never holds more than maxSize keys, however many distinct keys
// arrive inside one window.
func TestKeyCooldown_BoundedMemory(t *testing.T) {
	c := newKeyCooldown(3)
	for i, k := range []string{"a", "b", "c", "d", "e"} {
		assert.True(t, c.allow(cooldownTestProject, k, time.Minute, int64(i)))
		assert.LessOrEqual(t, c.lastMs.existing(cooldownTestProject).len(), 3)
	}
}

// A full tracker makes room by forgetting a key whose window has passed, which
// holds nothing back, even when a live key was used less recently; it never
// forgets a live key while an expired one is held.
func TestKeyCooldown_AFullTrackerKeepsItsLiveKeys(t *testing.T) {
	c := newKeyCooldown(3)
	assert.True(t, c.allow(cooldownTestProject, "long-1", time.Minute, 0))
	assert.True(t, c.allow(cooldownTestProject, "long-2", time.Minute, 1))
	assert.True(t, c.allow(cooldownTestProject, "short", testCooldown, 2), "used most recently, and the first to expire")

	assert.True(t, c.allow(cooldownTestProject, "newcomer", time.Minute, 5000), "room is made by dropping the expired key")
	assert.False(t, c.allow(cooldownTestProject, "long-1", time.Minute, 5001), "a live key is still held back")
	assert.False(t, c.allow(cooldownTestProject, "long-2", time.Minute, 5002), "so is the other")
	assert.False(t, c.allow(cooldownTestProject, "newcomer", time.Minute, 5003))
	assert.Equal(t, 3, c.lastMs.existing(cooldownTestProject).len())
}

// With nothing expired, the least recently used live key goes.
func TestKeyCooldown_AFullTrackerOfLiveKeysDropsTheLeastRecentlyUsed(t *testing.T) {
	c := newKeyCooldown(2)
	assert.True(t, c.allow(cooldownTestProject, "old", time.Hour, 0))
	assert.True(t, c.allow(cooldownTestProject, "recent", time.Hour, 1))
	assert.True(t, c.allow(cooldownTestProject, "newcomer", time.Hour, 2))
	assert.False(t, c.allow(cooldownTestProject, "recent", time.Hour, 3), "the more recent key is kept")
	assert.True(t, c.allow(cooldownTestProject, "old", time.Hour, 4), "the least recently used is the one forgotten")
}

// A key's window is stored with it: an entry a longer cooldown still holds
// back is not dropped before one whose window is over, however old it is.
func TestKeyCooldown_EachKeyIsKeptForItsOwnWindow(t *testing.T) {
	c := newKeyCooldown(2)
	assert.True(t, c.allow(cooldownTestProject, "two-hours", 2*time.Hour, 0))
	assert.True(t, c.allow(cooldownTestProject, "one-second", testCooldown, 1))
	now := int64(90 * 60 * 1000)
	assert.True(t, c.allow(cooldownTestProject, "newcomer", time.Minute, now))
	assert.False(t, c.allow(cooldownTestProject, "two-hours", 2*time.Hour, now+1), "held beyond the old one-hour retention")
}

// A project that fills its own store forgets only its own keys: another
// project's live cooldown is held however many keys the first sends, and the
// number of projects held is bounded, the least recently active making room.
func TestKeyCooldown_OneProjectFillingItsStoreLeavesAnothersKeysInPlace(t *testing.T) {
	c := newKeyCooldownWithLimits(3, 2)
	assert.True(t, c.allow("victim", "address", time.Hour, 0))
	for i := range 1000 {
		assert.True(t, c.allow("noisy", fmt.Sprint("address-", i), time.Hour, int64(1+i)))
	}
	assert.Equal(t, 3, c.lastMs.existing("noisy").len(), "the noisy project holds only its own share")
	assert.False(t, c.allow("victim", "address", time.Hour, 2000), "the victim's cooldown is still held")

	assert.True(t, c.allow("newcomer", "address", time.Hour, 2001), "a third project makes room for itself")
	assert.Len(t, c.lastMs.stores, 2)
	assert.False(t, c.allow("victim", "address", time.Hour, 2002), "by dropping the least active project, which was the noisy one")
	assert.Nil(t, c.lastMs.existing("noisy"))
}

// A project's keys are its own: the same key in two projects is two keys.
func TestKeyCooldown_ProjectsShareNoKeys(t *testing.T) {
	c := newKeyCooldown(0)
	assert.True(t, c.allow("a", "address", time.Hour, 0))
	assert.True(t, c.allow("b", "address", time.Hour, 1))
	assert.False(t, c.allow("a", "address", time.Hour, 2))
	assert.False(t, c.allow("b", "address", time.Hour, 2))
}
