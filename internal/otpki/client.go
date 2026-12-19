// Package otpki reads CA certificate chains using the generated ConnectRPC client.
package otpki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/google/uuid"
	cav1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_authority/v1"
	"github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_authority/v1/certificate_authorityv1connect"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// Config contains the connection and the CA selected for a Vault mount.
type Config struct {
	Endpoint               string `json:"endpoint"`
	TokenURL               string `json:"token_url"`
	ClientID               string `json:"client_id"`
	ClientSecret           string `json:"client_secret"`
	CertificateAuthorityID string `json:"certificate_authority_id"`
	TLSSkipVerify          bool   `json:"tls_skip_verify"`
}

// Validate checks the required connection settings without contacting OT PKI.
func (c Config) Validate() error {
	for name, value := range map[string]string{"endpoint": c.Endpoint, "token_url": c.TokenURL} {
		u, err := url.Parse(value)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("%s must be an HTTPS URL without credentials, query, or fragment", name)
		}
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return fmt.Errorf("client_id and client_secret are required")
	}
	if _, err := uuid.Parse(c.CertificateAuthorityID); err != nil {
		return fmt.Errorf("certificate_authority_id must be a UUID")
	}
	return nil
}

type Client struct {
	certificateAuthorities certificate_authorityv1connect.CertificateAuthorityServiceClient
	transport              *http.Transport
}

func NewClient(ctx context.Context, cfg Config) (*Client, error) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("default HTTP transport is not an *http.Transport")
	}
	transport := defaultTransport.Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Explicitly enabled by the operator for local development only.
		InsecureSkipVerify: cfg.TLSSkipVerify, //nolint:gosec // Config defaults to verification enabled.
	}
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	oauthConfig := clientcredentials.Config{
		ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, TokenURL: cfg.TokenURL,
	}
	tokenContext := context.WithValue(ctx, oauth2.HTTPClient, httpClient)
	rpcClient := &http.Client{
		Transport: &oauth2.Transport{Source: tokenSource{source: oauthConfig.TokenSource(tokenContext)}, Base: transport},
		Timeout:   httpClient.Timeout, CheckRedirect: httpClient.CheckRedirect,
	}
	return &Client{
		certificateAuthorities: certificate_authorityv1connect.NewCertificateAuthorityServiceClient(
			connect.NewClient(connecthttp.NewTransport(rpcClient, strings.TrimRight(cfg.Endpoint, "/"))),
		),
		transport: transport,
	}, nil
}

func (c *Client) Close() {
	c.transport.CloseIdleConnections()
}

type tokenSource struct {
	source oauth2.TokenSource
}

func (s tokenSource) Token() (*oauth2.Token, error) {
	token, err := s.source.Token()
	if err != nil {
		return nil, fmt.Errorf("OT PKI authentication failed; check OAuth credentials and token_url")
	}
	return token, nil
}

// FetchCAChain returns PEM certificates in OT PKI's order: selected CA first,
// followed by its issuers, with the root last. No CA material is stored locally.
func FetchCAChain(ctx context.Context, client *Client, caID string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resp, err := client.certificateAuthorities.GetCertificateAuthority(ctx, &cav1.GetCertificateAuthorityRequest{Id: caID})
	if err != nil {
		return nil, fmt.Errorf("fetch OT PKI CA: %w", err)
	}
	artifacts := resp.GetCertificateAuthority().GetCertificateChain()
	if len(artifacts) == 0 {
		return nil, fmt.Errorf("OT PKI CA has no certificate chain")
	}
	chain := make([]string, 0, len(artifacts))
	for _, artifact := range artifacts {
		if artifact.GetFormat() != "x509-der" {
			return nil, fmt.Errorf("unsupported CA certificate format %q; expected x509-der", artifact.GetFormat())
		}
		if _, err := x509.ParseCertificate(artifact.GetData()); err != nil {
			return nil, fmt.Errorf("parse OT PKI CA certificate: %w", err)
		}
		chain = append(chain, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: artifact.GetData()})))
	}
	return chain, nil
}
