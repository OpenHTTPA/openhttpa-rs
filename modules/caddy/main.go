// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	hcf "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	"github.com/openhttpa/openhttpa-go"
)

func init() {
	caddy.RegisterModule(OpenHttpa{})
	hcf.RegisterHandlerDirective("openhttpa", func(h hcf.Helper) (caddyhttp.MiddlewareHandler, error) {
		mod := new(OpenHttpa)
		err := mod.UnmarshalCaddyfile(h.Dispenser)
		return mod, err
	})
}

func main() {
	caddycmd.Main()
}

const MaxResponseBodySize = 10 * 1024 * 1024 // 10MB limit

// OpenHttpa is a Caddy module that enables OpenHTTPA features.
type OpenHttpa struct {
	// StrictAttestation refuses requests that are not sealed in a session.
	StrictAttestation bool `json:"strict_attestation,omitempty"`
}

// CaddyModule returns the Caddy module information.
func (OpenHttpa) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.openhttpa",
		New: func() caddy.Module { return new(OpenHttpa) },
	}
}

// Provision sets up the module.
func (h *OpenHttpa) Provision(ctx caddy.Context) error {
	return nil
}

// ServeHTTP implements caddyhttp.Handler.
func (h *OpenHttpa) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Handle Handshake (AtHS)
	if r.Method == http.MethodPost && r.URL.Path == "/api/attest" {
		// [H-03 Hardening] OOM Mitigation: Limit request body size for handshakes
		limitedBody := io.LimitReader(r.Body, 64*1024) // Handshakes should be small (<64KB)
		body, err := io.ReadAll(limitedBody)
		if err != nil {
			return caddyhttp.Error(http.StatusBadRequest, err)
		}

		resp, err := openhttpa.ServerHandshake(string(body))
		if err != nil {
			return caddyhttp.Error(http.StatusForbidden, err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(resp))
		return nil
	}

	// Handle Trusted Request (TrR)
	if atbID := r.Header.Get("Attest-Base-ID"); atbID != "" {
		// [M-01 Hardening] Limit request size
		limitedBody := io.LimitReader(r.Body, MaxResponseBodySize)
		body, err := io.ReadAll(limitedBody)
		if err != nil {
			return caddyhttp.Error(http.StatusRequestEntityTooLarge, err)
		}

		var trr struct {
			Ciphertext string `json:"ciphertext"`
		}
		if err := json.Unmarshal(body, &trr); err != nil {
			return caddyhttp.Error(http.StatusBadRequest, err)
		}

		plaintextHex, request, err := openhttpa.ServerDecrypt(r, trr.Ciphertext)
		if err != nil {
			return caddyhttp.Error(http.StatusForbidden, err)
		}
		plaintextBytes, err := hex.DecodeString(plaintextHex)
		if err != nil {
			return caddyhttp.Error(http.StatusInternalServerError, fmt.Errorf("failed to decode decrypted plaintext hex: %w", err))
		}
		plaintext := string(plaintextBytes)

		// Replace request body with decrypted plaintext
		r.Body = io.NopCloser(strings.NewReader(plaintext))
		r.ContentLength = int64(len(plaintextBytes))
		r.Header.Set("Content-Length", fmt.Sprint(len(plaintextBytes)))
		// Conditional, partial and compressed answers make no sense once sealed.
		for _, name := range []string{"Accept-Encoding", "Range", "If-None-Match", "If-Modified-Since"} {
			r.Header.Del(name)
		}

		// [H-04 Hardening] Intercept response for TrS without full buffering if possible.
		// For now, we still need to buffer to encrypt the full payload as OpenHTTPA v0.1.0
		// uses monolithic AEAD for simplicity. However, we add an explicit size check
		// during capture to prevent memory exhaustion.
		rw := &responseInterceptor{
			ResponseWriter: w,
			body:           new(strings.Builder),
			maxSize:        MaxResponseBodySize,
		}
		err = next.ServeHTTP(rw, r)
		if err != nil {
			return err
		}

		// Handlers may ignore a failed write. Never seal half a response.
		if rw.tooBig {
			return caddyhttp.Error(http.StatusBadGateway, fmt.Errorf("response is too large to seal"))
		}

		// Encrypt response
		respPlaintextHex := hex.EncodeToString([]byte(rw.body.String()))
		ciphertext, err := openhttpa.ServerEncrypt(atbID, request, respPlaintextHex)
		if err != nil {
			return caddyhttp.Error(http.StatusInternalServerError, err)
		}

		// Send encrypted response. These describe the plaintext body.
		for _, name := range []string{"Content-Length", "Content-Encoding", "Etag", "Accept-Ranges"} {
			w.Header().Del(name)
		}
		w.Header().Set("Content-Type", "application/json")
		if rw.status == 0 {
			rw.status = http.StatusOK
		}
		w.WriteHeader(rw.status)
		w.Write([]byte(ciphertext))
		return nil
	}

	if h.StrictAttestation {
		return caddyhttp.Error(http.StatusUnauthorized, fmt.Errorf("not an attested request"))
	}
	return next.ServeHTTP(w, r)
}

// responseInterceptor holds a response back until it is encrypted. It must not
// offer http.Flusher or http.Hijacker: both would let the handler write
// plaintext straight to the client.
type responseInterceptor struct {
	http.ResponseWriter
	body    *strings.Builder
	status  int
	maxSize int
	tooBig  bool
}

func (rw *responseInterceptor) WriteHeader(status int) {
	// 1xx responses are not the answer, and are not sealed.
	if rw.status == 0 && status >= 200 {
		rw.status = status
	}
}

func (rw *responseInterceptor) Write(b []byte) (int, error) {
	rw.WriteHeader(http.StatusOK)
	if rw.tooBig || rw.body.Len()+len(b) > rw.maxSize {
		rw.tooBig = true
		return 0, fmt.Errorf("response body exceeds MaxResponseBodySize (%d bytes)", rw.maxSize)
	}
	return rw.body.Write(b)
}

// UnmarshalCaddyfile sets up the module from Caddyfile.
func (h *OpenHttpa) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // directive name
	for d.NextBlock(0) {
		if d.Val() != "strict_attestation" {
			return d.Errf("unknown openhttpa option %q", d.Val())
		}
		var value string
		if !d.Args(&value) {
			return d.ArgErr()
		}
		strict, err := strconv.ParseBool(value)
		if err != nil {
			return d.Errf("strict_attestation: %v", err)
		}
		h.StrictAttestation = strict
	}
	return nil
}

// Interface guards
var (
	_ caddy.Provisioner           = (*OpenHttpa)(nil)
	_ caddyhttp.MiddlewareHandler = (*OpenHttpa)(nil)
	_ caddyfile.Unmarshaler       = (*OpenHttpa)(nil)
)
