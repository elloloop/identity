package document

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/pkg/netguard"
)

// hostileWord is in everything that the hosts of these tests send, and may be in no error.
const hostileWord = "marrow"

// hostileReads counts what is read of the body of an answer.
type hostileReads struct {
	io.ReadCloser
	count *atomic.Int64
}

func (r hostileReads) Read(into []byte) (int, error) {
	n, err := r.ReadCloser.Read(into)
	r.count.Add(int64(n))
	return n, err
}

// hostileCounted is a client that goes the way of another, and counts what is read of each answer.
func hostileCounted(client *http.Client, count *atomic.Int64) *http.Client {
	counted, way := *client, client.Transport
	counted.Transport = documentAsks(func(r *http.Request) (*http.Response, error) {
		answer, err := way.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		answer.Body = hostileReads{ReadCloser: answer.Body, count: count}
		return answer, nil
	})
	return &counted
}

// hostileJSON says that what follows is JSON, and sends that much of it at once.
func hostileJSON(w http.ResponseWriter, begins string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, begins) // Whether it arrives is for the test to say.
	_ = http.NewResponseController(w).Flush()
}

func TestAHostThatMeansHarm(t *testing.T) {
	t.Parallel()

	const path = "/client.json"
	sound := func(t *testing.T, address string) string {
		t.Helper()
		return string(documentSaying(t, map[string]any{"client_id": address, "client_name": hostileWord}))
	}
	for says, tc := range map[string]struct {
		// answer is how the host answers, where sound is a document that would be good at that address.
		answer func(sound string) http.HandlerFunc
		wrong  error
		result string
		// slow is where nothing but the end of the time ends it.
		slow bool
	}{
		"leads on to a sound document": {
			answer: func(sound string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == path {
						http.Redirect(w, r, "/"+hostileWord, http.StatusFound)
						return
					}
					hostileJSON(w, sound)
				}
			},
			wrong: ErrDocument, result: "bad",
		},
		"never ends": {
			answer: func(string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					hostileJSON(w, `{"client_name":"`)
					for {
						if _, err := io.WriteString(w, hostileWord); err != nil {
							return
						}
					}
				}
			},
			wrong: ErrDocument, result: "bad",
		},
		"sends a byte a second": {
			answer: func(string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					hostileJSON(w, `{"client_name":"`+hostileWord)
					second := time.NewTicker(time.Second)
					defer second.Stop()
					for {
						select {
						case <-second.C:
							hostileJSON(w, "a")
						case <-r.Context().Done():
							return
						}
					}
				}
			},
			wrong: ErrSilent, result: "silent", slow: true,
		},
		"sends a byte too many": {
			answer: func(sound string) http.HandlerFunc {
				return documentServed([]byte(sound + strings.Repeat(" ", mostBytes+1-len(sound))))
			},
			wrong: ErrDocument, result: "bad",
		},
		"packs a gigabyte into little": {
			answer: func(string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Encoding", "gzip")
					w.Header().Set("Content-Type", "application/json")
					zip, much := gzip.NewWriter(w), []byte(strings.Repeat(hostileWord, 10<<10))
					for sent := 0; sent < 1<<30; sent += len(much) {
						if _, err := zip.Write(much); err != nil {
							return
						}
					}
					_ = zip.Close()
				}
			},
			wrong: ErrDocument, result: "bad",
		},
		"packs it and does not say so": {
			answer: func(sound string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					zip := gzip.NewWriter(w)
					_, _ = io.WriteString(zip, sound) // Whether it arrives is for the test to say.
					_ = zip.Close()
				}
			},
			wrong: ErrDocument, result: "bad",
		},
		"sends a page": {
			answer: func(sound string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = io.WriteString(w, sound) // Whether it arrives is for the test to say.
				}
			},
			wrong: ErrDocument, result: "bad",
		},
		"hangs up in the middle": {
			answer: func(sound string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					line, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						return
					}
					_, _ = io.WriteString(line, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n"+sound[:len(sound)/2])
					_ = line.Close()
				}
			},
			wrong: ErrSilent, result: "silent",
		},
		"names a program in other letters": {
			answer: func(sound string) http.HandlerFunc {
				return documentServed([]byte(strings.Replace(sound, `"https://notes.example.com:`, `"https://NOTES.example.com:`, 1)))
			},
			wrong: ErrDocument, result: "bad",
		},
		"names another program, and then this one": {
			answer: func(sound string) http.HandlerFunc {
				return documentServed([]byte(`{"client_id":"https://` + hostileWord + `.example/a",` + sound[1:]))
			},
			wrong: ErrDocument, result: "bad",
		},
		"names this program, and then another": {
			answer: func(sound string) http.HandlerFunc {
				return documentServed([]byte(sound[:len(sound)-1] + `,"client_id":"https://` + hostileWord + `.example/a"}`))
			},
			wrong: ErrDocument, result: "bad",
		},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			host := newDocumentHost(t)
			address := host.at(t, "notes.example.com", path)
			good := sound(t, address.URL)
			_, err := Read([]byte(good), address)
			require.NoError(t, err, "but for what the host does, it would be good")
			host.serves(tc.answer(good))
			var read atomic.Int64
			desk := newDocumentDesk(hostileCounted(host.here(t), &read))

			began := time.Now()
			got, goodMs, err := desk.Document(t.Context(), address)
			took := time.Since(began)
			require.ErrorIs(t, err, tc.wrong)
			assert.Zero(t, got)
			assert.Zero(t, goodMs)
			assert.Less(t, took, 2*fetchIn)
			if tc.slow {
				assert.GreaterOrEqual(t, took, fetchIn)
			}
			assert.LessOrEqual(t, read.Load(), int64(mostBytes+1))
			for _, word := range []string{hostileWord, "example", "client.json", "127.0.0.1"} {
				assert.NotContains(t, err.Error(), word)
			}

			_, _, again := desk.Document(t.Context(), address)
			assert.Equal(t, err, again)
			assert.EqualValues(t, 1, host.asked.Load(), "it is asked once, and once a minute at most")
			assert.Equal(t, []string{tc.result}, desk.heard())
		})
	}
}

func TestTheClientReachesNoInsideAddress(t *testing.T) {
	t.Parallel()

	// served is the client as the service makes it, with what kept it from connecting last.
	served := func(client *http.Client, kept *error) *http.Client {
		way := client.Transport
		client.Transport = documentAsks(func(r *http.Request) (*http.Response, error) {
			answer, err := way.RoundTrip(r)
			*kept = err
			return answer, err
		})
		return observability.WrapHTTPClient(client)
	}

	host := newDocumentHost(t)
	host.serves(documentServed(documentSaying(t, nil)))
	// 192.0.2.1 leads nowhere, and is let through to stand for an address outside.
	outside := netguard.NewPolicy([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil)
	for name, leads := range map[string][]string{
		"this-machine":   {"127.0.0.1"},
		"private":        {"10.0.0.1"},
		"metadata":       {"169.254.169.254"},
		"local-six":      {"fd00::1"},
		"wrapped":        {"::ffff:10.0.0.1"},
		"wrapped-here":   {"::ffff:127.0.0.1"},
		"here-six":       {"::1"},
		"any":            {"0.0.0.0"},
		"public-private": {"192.0.2.1", "127.0.0.1"},
		"private-public": {"127.0.0.1", "192.0.2.1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var kept error
			client := host.client(t, outside, func(string) []netip.Addr {
				addrs := make([]netip.Addr, 0, len(leads))
				for _, lead := range leads {
					addrs = append(addrs, netip.MustParseAddr(lead))
				}
				return addrs
			})
			desk := newDocumentDesk(served(client, &kept))
			address := host.at(t, name+".example.com", "/client.json")
			_, _, err := desk.Document(t.Context(), address)
			require.ErrorIs(t, err, ErrSilent)
			require.EqualError(t, err, ErrSilent.Error(), "it is said of each in the same words")
			require.ErrorIs(t, kept, netguard.ErrBlocked, "the guard kept it, and not the line")
			_, err = desk.Keys(t.Context(), address, host.at(t, name+".example.com", "/keys.json").URL)
			require.EqualError(t, err, ErrSilent.Error())
			assert.Zero(t, host.connected.Load())
		})
	}

	t.Run("a host that is down is said in the same words", func(t *testing.T) {
		t.Parallel()
		down := newDocumentHost(t)
		address := down.at(t, "notes.example.com", "/client.json")
		var kept error
		desk := newDocumentDesk(served(down.here(t), &kept))
		down.server.Close()
		_, _, err := desk.Document(t.Context(), address)
		require.EqualError(t, err, ErrSilent.Error())
		require.Error(t, kept)
		assert.NotErrorIs(t, kept, netguard.ErrBlocked)
	})

	t.Run("public at the first look, and inside at the second", func(t *testing.T) {
		t.Parallel()
		turning := newDocumentHost(t)
		address := turning.at(t, "notes.example.com", "/client.json")
		sound := documentServed(documentSaying(t, map[string]any{"client_id": address.URL}))
		turning.serves(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			sound(w, r)
		})
		// 127.0.0.1 is let through, and so stands for an address outside. 0.0.0.0 is not, though it leads to the same host:
		// whoever connected to it would be answered.
		policy := netguard.NewPolicy([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, nil)
		var looked atomic.Int64
		client := turning.client(t, policy, func(string) []netip.Addr {
			if looked.Add(1) == 1 {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			}
			return []netip.Addr{netip.MustParseAddr("0.0.0.0")}
		})
		var kept error
		desk := newDocumentDesk(served(client, &kept))
		_, _, err := desk.Document(t.Context(), address)
		require.NoError(t, err)
		assert.EqualValues(t, 1, looked.Load(), "the address that was looked at is the one that is connected to")

		_, _, err = desk.Document(t.Context(), address)
		require.EqualError(t, err, ErrSilent.Error())
		require.ErrorIs(t, kept, netguard.ErrBlocked)
		assert.EqualValues(t, 2, looked.Load())
		assert.EqualValues(t, 1, turning.connected.Load())
		assert.EqualValues(t, 1, turning.asked.Load())
	})
}

func TestAThousandAskForOneDocument(t *testing.T) {
	t.Parallel()

	const many = 1000

	t.Run("all have it", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address, desk := host.at(t, "notes.example.com", "/client.json"), newDocumentDesk(host.here(t))
		body, gathered := documentSaying(t, map[string]any{"client_id": address.URL}), make(chan struct{})
		host.serves(documentHeld(gathered, documentServed(body)))
		want, err := Read(body, address)
		require.NoError(t, err)
		documents, errs := documentTogether(many, desk, address, gathered, func(int) context.Context { return t.Context() })
		for i := range documents {
			require.NoError(t, errs[i])
			require.Equal(t, want, documents[i])
		}
		assert.EqualValues(t, 1, host.asked.Load())
	})

	t.Run("one of them gives up", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address, desk := host.at(t, "notes.example.com", "/client.json"), newDocumentDesk(host.here(t))
		body, gathered := documentSaying(t, map[string]any{"client_id": address.URL}), make(chan struct{})
		host.serves(documentHeld(gathered, documentServed(body)))
		gone, goes := context.WithCancel(t.Context())
		goes()
		const one = many / 2
		_, errs := documentTogether(many, desk, address, gathered, func(i int) context.Context {
			if i == one {
				return gone
			}
			return t.Context()
		})
		for i, err := range errs {
			if i == one && err != nil {
				require.ErrorIs(t, err, context.Canceled)
				continue
			}
			require.NoError(t, err)
		}
		assert.EqualValues(t, 1, host.asked.Load())
	})

	t.Run("the host fails", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address, desk := host.at(t, "notes.example.com", "/client.json"), newDocumentDesk(host.here(t))
		gathered := make(chan struct{})
		host.serves(documentHeld(gathered, documentStatus(http.StatusServiceUnavailable)))
		_, errs := documentTogether(many, desk, address, gathered, func(int) context.Context { return t.Context() })
		for _, err := range errs {
			require.ErrorIs(t, err, ErrSilent)
		}
		assert.EqualValues(t, 1, host.asked.Load())

		asks := func() {
			_, _, err := desk.Document(t.Context(), address)
			require.ErrorIs(t, err, ErrSilent)
		}
		desk.clock.Add(badFor.Milliseconds() - 1)
		asks()
		assert.EqualValues(t, 1, host.asked.Load(), "for a minute nobody asks it again")
		desk.clock.Add(1)
		asks()
		asks()
		assert.EqualValues(t, 2, host.asked.Load(), "and then once more")
		assert.Equal(t, []string{"silent", "silent"}, desk.heard())
	})
}
