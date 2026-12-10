package main

import (
	"testing"
	"time"
)

// When the first report fails (the server is down at boot), the agent has no
// assets to ask about, so it skips the check-again poll and nextPoll never
// moves. It must then sleep until the next collection instead of waking at
// once on a nextPoll in the past, which spun a CPU core (#734).
func TestAgentWakeIgnoresPollWithoutAssets(t *testing.T) {
	now := time.Now()
	nextCollect := now.Add(6 * time.Hour)
	stalePoll := now.Add(-time.Minute)
	if got := agentWake(nextCollect, now.Add(5*time.Minute), stalePoll, false, true, false); !got.Equal(nextCollect) {
		t.Errorf("no assets yet: wake %v, want the next collection %v", got.Sub(now), nextCollect.Sub(now))
	}
	// With assets the poll still sets the wake time.
	poll := now.Add(45 * time.Second)
	if got := agentWake(nextCollect, now.Add(5*time.Minute), poll, false, true, true); !got.Equal(poll) {
		t.Errorf("with assets: wake %v, want the poll %v", got.Sub(now), poll.Sub(now))
	}
	// Remediation checks still wake the agent when remediating, not otherwise.
	action := now.Add(5 * time.Minute)
	if got := agentWake(nextCollect, action, stalePoll, true, true, false); !got.Equal(action) {
		t.Errorf("remediating: wake %v, want the action check %v", got.Sub(now), action.Sub(now))
	}
	if got := agentWake(nextCollect, action, poll, false, false, true); !got.Equal(nextCollect) {
		t.Errorf("polling off: wake %v, want the next collection %v", got.Sub(now), nextCollect.Sub(now))
	}
}
