package cti

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// Download fetches a sample from MalwareBazaar. The answer stays the encrypted
// archive: only the isolated analyzer opens it. reason is "" on success.
func (c *Client) Download(ctx context.Context, sha, key string) (archive []byte, reason string) {
	q := abuseForm("https://mb-api.abuse.ch/api/v1/", key, url.Values{"query": {"get_file"}, "sha256_hash": {sha}}, nil)[0]
	q.timeout, q.limit = 3*time.Minute, MaxSample+1<<20
	raw, status, reason := c.do(ctx, q)
	if reason != "" {
		return nil, reason
	}
	if bytes.HasPrefix(raw, []byte("PK\x03\x04")) {
		return raw, ""
	}
	var v struct {
		Status string `json:"query_status"`
	}
	_ = json.Unmarshal(raw, &v)
	if status == http.StatusNotFound || v.Status == "file_not_found" || v.Status == "hash_not_found" {
		return nil, "sample_not_found"
	}
	return nil, "format"
}

// DownloadRun records that a sample was fetched, or why it was not.
func DownloadRun(sha string, size int, reason string) (Run, []byte) {
	r := Run{ID: NewID(), Source: SourceDownload, Query: sha, Status: "success", Reason: reason, Valid: true, Collected: time.Now().UTC()}
	raw, _ := json.Marshal(map[string]any{"from": "malwarebazaar", "sha256": sha, "size": size, "reason": reason, "at": r.Collected})
	r.Hash = Hash(raw)
	if reason != "" {
		r.Status = "failed"
		return r, raw
	}
	r.fact(1, KindSHA256, sha, "sample_download", nil, "MalwareBazaar")
	return r, raw
}
