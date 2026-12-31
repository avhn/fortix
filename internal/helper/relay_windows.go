package helper

import (
	"time"

	"github.com/avhn/fortix/internal/openfortivpn"
)

// pendingPIN binds one credential waiter to a random public challenge identifier.
// Its one-slot response channel is owned by the supervisor and consumed by the relay.
type pendingPIN struct {
	id      string
	expires time.Time
	request openfortivpn.Request
	reply   chan pinReply
}
