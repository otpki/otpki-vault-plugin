package otpki

import (
	"context"
	"sync"
)

type Cache struct {
	mu     sync.Mutex
	client API
	config Config
}

func (c *Cache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client != nil {
		c.client.Close()
		c.client = nil
	}
	c.config = Config{}
}

func (c *Cache) Get(ctx context.Context, cfg Config) (API, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client != nil && c.config == cfg {
		return c.client, nil
	}
	client, err := NewClient(context.WithoutCancel(ctx), cfg)
	if err != nil {
		return nil, err
	}
	if c.client != nil {
		c.client.Close()
	}
	c.client, c.config = client, cfg
	return client, nil
}
