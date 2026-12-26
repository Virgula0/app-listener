package catalog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	defaultReleases = "https://github.com/Virgula0/app-listener-catalog/releases"
	// maxIndexSize and maxSignatureSize bound what is read before anything is verified.
	maxIndexSize     = 1 << 20
	maxSignatureSize = 64
	fetchTimeout     = 60 * time.Second
)

// Client downloads catalog releases. No API call: a fixed URL has no rate limit.
type Client struct {
	http *http.Client
	base string
}

func NewClient() *Client {
	return &Client{base: releases(), http: &http.Client{Timeout: fetchTimeout, CheckRedirect: keepHTTPS}}
}

func keepHTTPS(req *http.Request, via []*http.Request) error {
	switch {
	case len(via) >= 10:
		return errors.New("too many redirects")
	case via[0].URL.Scheme == "https" && req.URL.Scheme != "https":
		return fmt.Errorf("refusing the redirect to %s: not https", req.URL.Redacted())
	}
	return nil
}

// Index downloads the last release's index and checks its signature.
func (c *Client) Index(ctx context.Context) (ix *Index, data, sig []byte, err error) {
	if data, err = c.get(ctx, "latest/download/"+IndexFile, maxIndexSize); err != nil {
		return nil, nil, nil, err
	}
	if sig, err = c.get(ctx, "latest/download/"+SignatureFile, maxSignatureSize); err != nil {
		return nil, nil, nil, err
	}
	ix, err = ReadIndex(data, sig)
	return ix, data, sig, err
}

// Catalog downloads r's catalog and checks it against the hash the signed index pins.
func (c *Client) Catalog(ctx context.Context, r *Release) ([]byte, error) {
	data, err := c.get(ctx, "download/v"+r.Version+"/"+CatalogFile, r.Size)
	if err != nil {
		return nil, err
	}
	return data, r.Matches(data)
}

func (c *Client) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	url := c.base + "/" + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "app-listener-updater")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("downloading %s: HTTP %d", url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", url, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("downloading %s: larger than %d bytes", url, limit)
	}
	return data, nil
}
