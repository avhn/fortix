package helper

// pinReply transfers an owned secret only through a private single-use channel.
type pinReply struct {
	Secret []byte
	Cancel bool
}

// discardReply clears an abandoned secret after the actor has withdrawn its route.
func (p *pendingPIN) discardReply() {
	select {
	case abandoned := <-p.reply:
		clear(abandoned.Secret)
	default:
	}
}
