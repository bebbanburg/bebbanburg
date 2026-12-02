package feeds

import (
	"github.com/bebbanburg/fingerprint/tcp"
)

func parseP0f(_ Env, _ Feed, body []byte) (Result, error) {
	s, err := tcp.ParseP0f(body)
	return Result{TCPSigs: s}, err
}

func parseSatoriTCP(_ Env, _ Feed, body []byte) (Result, error) {
	s, err := tcp.ParseSatori(body)
	return Result{TCPSigs: s}, err
}
