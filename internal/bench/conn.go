package bench

import (
	"net"
	"sync"
)

// countingConn records bytes per direction and the size of each flight
// (a run of writes or reads without a direction change).
type countingConn struct {
	net.Conn
	mu      sync.Mutex
	sent    int
	recv    int
	flights []flight
}

type flight struct {
	Dir   byte // 'c' client->server, 's' server->client
	Bytes int
}

func (c *countingConn) note(dir byte, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.flights) == 0 || c.flights[len(c.flights)-1].Dir != dir {
		c.flights = append(c.flights, flight{Dir: dir})
	}
	c.flights[len(c.flights)-1].Bytes += n
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.sent += n
	c.note('c', n)
	return n, err
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.recv += n
	if n > 0 {
		c.note('s', n)
	}
	return n, err
}
