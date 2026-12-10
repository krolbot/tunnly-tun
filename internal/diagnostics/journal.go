// SPDX-License-Identifier: Apache-2.0
package diagnostics

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	capacity   = 512
	maxMessage = 2048
)

type Event struct {
	Sequence     int64     `json:"sequence"`
	Time         time.Time `json:"time"`
	Generation   int64     `json:"generation"`
	NetworkEpoch int64     `json:"networkEpoch"`
	Engine       string    `json:"engine"`
	Level        string    `json:"level"`
	Kind         string    `json:"kind"`
	FlowID       int64     `json:"flowId,omitempty"`
	Message      string    `json:"message"`
	Truncated    bool      `json:"truncated,omitempty"`
}

type Journal struct {
	level   atomic.Int32
	mu      sync.Mutex
	entries [capacity]Event
	next    int64
}

// A zero Journal records info and more severe events.
func (j *Journal) SetLevel(level string) bool {
	switch level {
	case "off", "error", "warning", "info", "debug":
		j.level.Store(int32(rank(level) - rank("info")))
		return true
	default:
		return false
	}
}

func rank(level string) int {
	switch level {
	case "error":
		return 1
	case "warning":
		return 2
	case "info":
		return 3
	case "debug":
		return 4
	default:
		return 0
	}
}

func (j *Journal) Level() string {
	return [...]string{"off", "error", "warning", "info", "debug"}[int(j.level.Load())+rank("info")]
}

func (j *Journal) Record(generation, epoch int64, engine, level, kind, message string) {
	j.record(generation, epoch, engine, level, kind, 0, message)
}

func (j *Journal) record(generation, epoch int64, engine, level, kind string, flowID int64, message string) {
	if level := rank(level); level == 0 || level > int(j.level.Load())+rank("info") {
		return
	}
	truncated := len(message) > maxMessage
	message = strings.ToValidUTF8(message[:min(len(message), maxMessage)], "\uFFFD")
	if len(message) > maxMessage {
		truncated = true
		end := maxMessage
		for !utf8.RuneStart(message[end]) {
			end--
		}
		message = message[:end]
	}
	// Do not retain an arbitrarily large backing string from an upstream message.
	message = strings.Clone(message)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.next++
	j.entries[(j.next-1)%capacity] = Event{j.next, time.Now(), generation, epoch, engine, level, kind, flowID, message, truncated}
}

type Page struct {
	Events []Event `json:"events"`
	Next   int64   `json:"next"`
	Lost   int64   `json:"lost"`
}

// Read returns the retained events after an exclusive cursor, in append order.
func (j *Journal) Read(after int64, limit int) Page {
	j.mu.Lock()
	defer j.mu.Unlock()
	oldest := max(0, j.next-capacity)
	p := Page{Events: make([]Event, 0, limit), Next: max(oldest, min(after, j.next)), Lost: max(0, oldest-after)}
	for p.Next < j.next && len(p.Events) < limit {
		p.Events = append(p.Events, j.entries[p.Next%capacity])
		p.Next++
	}
	return p
}

type emitterKey struct{}

type Emitter struct {
	ctx               context.Context
	journal           *Journal
	generation, epoch int64
	engine            string
}

func WithEmitter(ctx context.Context, journal *Journal, generation, epoch int64, engine string) context.Context {
	return context.WithValue(ctx, emitterKey{}, Emitter{ctx, journal, generation, epoch, engine})
}

func FromContext(ctx context.Context) Emitter {
	e, _ := ctx.Value(emitterKey{}).(Emitter)
	return e
}

func (e Emitter) Enabled(level string) bool {
	if e.journal == nil || e.ctx.Err() != nil {
		return false
	}
	n := rank(level)
	return n > 0 && n <= int(e.journal.level.Load())+rank("info")
}

func (e Emitter) Emit(level, kind, message string) {
	e.EmitFlow(level, kind, 0, message)
}

func (e Emitter) EmitFlow(level, kind string, flowID int64, message string) {
	if e.Enabled(level) {
		e.journal.record(e.generation, e.epoch, e.engine, level, kind, flowID, message)
	}
}
