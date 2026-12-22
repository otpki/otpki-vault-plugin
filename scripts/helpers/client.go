package helpers

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

type Config struct {
	Endpoint      string
	TokenURL      string
	ClientID      string
	ClientSecret  string
	TLSSkipVerify bool
}

type Client struct {
	http      *http.Client
	endpoint  string
	transport *http.Transport
}

func NewClient(ctx context.Context, cfg Config) (*Client, error) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("default HTTP transport is not an *http.Transport")
	}
	transport := defaultTransport.Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.TLSSkipVerify}
	httpClient := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	tokenContext := context.WithValue(ctx, oauth2.HTTPClient, httpClient)
	credentials := clientcredentials.Config{
		ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, TokenURL: cfg.TokenURL,
	}
	source := credentials.TokenSource(tokenContext)
	token, err := source.Token()
	if err != nil {
		transport.CloseIdleConnections()
		return nil, fmt.Errorf("keycloak login: %w", err)
	}
	return &Client{
		http: &http.Client{
			Transport: &oauth2.Transport{Base: transport, Source: oauth2.ReuseTokenSource(token, source)},
			Timeout:   httpClient.Timeout,
		},
		endpoint: strings.TrimRight(cfg.Endpoint, "/"), transport: transport,
	}, nil
}

func (c *Client) Close() {
	c.transport.CloseIdleConnections()
}
