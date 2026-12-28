package app

import (
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/words"
)

// makeWords makes what people read: the project's look, the words of its messages, and their languages. The words that
// a project does not change are in the binary.
func makeWords(h *host, a *areas) error {
	return wordsOf(words.Load, h, a)
}

// wordsOf makes them over the library that load reads. A file of it that does not hold stops the start.
func wordsOf(load func() (*words.Library, error), h *host, a *areas) error {
	library, err := load()
	if err != nil {
		return fmt.Errorf("reading the words of messages: %w", err)
	}
	return put("words", &a.words.Service, words.New, words.Deps{
		DB:        h.db,
		Looks:     store.NewTenantLooks(h.db),
		Words:     store.NewMessageWords(h.db),
		Languages: store.NewAccountLanguages(h.db),
		Library:   library,
		Projects:  &a.settings,
		Events:    &a.event,
		Settings:  h.own,
		Mail:      &a.message,
		Addresses: &a.account,
		// It has no number of its own and the size every limiter has: how many go in an hour is said with each question.
		Tests: middleware.NewFixedWindowLimiter(time.Hour, 0, 0),
		Log:   h.log,
		Now:   h.now,
	})
}
