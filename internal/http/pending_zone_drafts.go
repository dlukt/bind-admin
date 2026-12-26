package http

import (
	"crypto/rand"
	"slices"
	"sync"
	"time"

	"github.com/dlukt/bind-admin/internal/bind"
)

const (
	zoneDraftLifetime = 15 * time.Minute
	zoneDraftCount    = 16
	zoneDraftBytes    = 128 << 20
)

type pendingZoneDraft struct {
	draft   *bind.Draft
	back    string
	owner   string
	token   string
	expires time.Time
	bytes   int
}

type pendingZoneDrafts struct {
	mu      sync.Mutex
	entries []pendingZoneDraft
}

func (s *pendingZoneDrafts) put(owner, back string, draft *bind.Draft) string {
	size := 0
	for _, file := range draft.CandidateFiles() {
		size += len(file.After)
	}
	if size > zoneDraftBytes {
		return ""
	}
	entry := pendingZoneDraft{
		draft: draft, back: back, owner: owner, token: rand.Text(),
		expires: time.Now().Add(zoneDraftLifetime), bytes: size,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.discardExpired()
	for len(s.entries) >= zoneDraftCount || s.bytes()+size > zoneDraftBytes {
		s.entries = slices.Delete(s.entries, 0, 1)
	}
	s.entries = append(s.entries, entry)
	return entry.token
}

func (s *pendingZoneDrafts) take(owner, token string) (pendingZoneDraft, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.discardExpired()
	for i, entry := range s.entries {
		if entry.owner == owner && entry.token == token {
			s.entries = slices.Delete(s.entries, i, i+1)
			return entry, true
		}
	}
	return pendingZoneDraft{}, false
}

func (s *pendingZoneDrafts) discardExpired() {
	now := time.Now()
	s.entries = slices.DeleteFunc(s.entries, func(entry pendingZoneDraft) bool {
		return !entry.expires.After(now)
	})
}

func (s *pendingZoneDrafts) bytes() int {
	total := 0
	for _, entry := range s.entries {
		total += entry.bytes
	}
	return total
}
