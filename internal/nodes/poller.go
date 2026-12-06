// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"
)

// Poller periodically fetches /api/system/info and /api/system/stats from
// every enrolled node. Read-only: it never changes anything on a node.
type Poller struct {
	Store    *Store
	Interval time.Duration

	mu      sync.Mutex
	clients map[int64]cachedClient
	locks   map[int64]*sync.Mutex // one poll per node at a time
}

type cachedClient struct {
	key    string // url|fingerprint|token: rebuild the client if any change
	client *Client
}

const maxConcurrentPolls = 8

// Run polls until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	p.PollAll(ctx)
	t := time.NewTicker(p.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.PollAll(ctx)
		}
	}
}

// PollAll polls every node with bounded concurrency.
func (p *Poller) PollAll(ctx context.Context) {
	list, err := p.Store.List()
	if err != nil {
		slog.Error("poller: list nodes", "err", err)
		return
	}
	sem := make(chan struct{}, maxConcurrentPolls)
	var wg sync.WaitGroup
	for _, n := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func(id int64) {
			defer wg.Done()
			defer func() { <-sem }()
			p.PollOne(ctx, id)
		}(n.ID)
	}
	wg.Wait()
	p.forgetDeleted(list)
}

func (p *Poller) forgetDeleted(list []Node) {
	live := map[int64]bool{}
	for _, n := range list {
		live[n.ID] = true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for id := range p.clients {
		if !live[id] {
			delete(p.clients, id)
			delete(p.locks, id)
		}
	}
}

func (p *Poller) client(id int64) (*Client, error) {
	url, fp, tok, err := p.Store.credentials(id)
	if err != nil {
		return nil, err
	}
	key := url + "|" + fp + "|" + tok
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.clients == nil {
		p.clients = map[int64]cachedClient{}
	}
	if c, ok := p.clients[id]; ok && c.key == key {
		return c.client, nil
	}
	c := NewClient(url, fp, tok)
	p.clients[id] = cachedClient{key: key, client: c}
	return c, nil
}

func (p *Poller) nodeLock(id int64) *sync.Mutex {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.locks == nil {
		p.locks = map[int64]*sync.Mutex{}
	}
	l, ok := p.locks[id]
	if !ok {
		l = &sync.Mutex{}
		p.locks[id] = l
	}
	return l
}

// PollOne refreshes a single node's status now.
func (p *Poller) PollOne(ctx context.Context, id int64) {
	l := p.nodeLock(id)
	l.Lock()
	defer l.Unlock()

	c, err := p.client(id)
	if err != nil {
		p.Store.recordPoll(id, "error", "cannot load node credentials: "+err.Error(), nil, nil)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var info, stats json.RawMessage
	err = c.GetJSON(ctx, "/api/system/info", &info)
	if err == nil {
		err = c.GetJSON(ctx, "/api/system/stats", &stats)
	}
	if err != nil {
		status := "error"
		var ne net.Error
		var oe *net.OpError
		if errors.As(err, &oe) || (errors.As(err, &ne) && ne.Timeout()) {
			status = "offline"
		}
		if errors.Is(err, ErrFingerprintMismatch) {
			status = "error"
		}
		p.Store.recordPoll(id, status, err.Error(), nil, nil)
		return
	}
	p.Store.recordPoll(id, "online", "", info, stats)
}
