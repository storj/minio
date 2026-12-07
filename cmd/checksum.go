// Copyright (C) 2026 Storj Labs, Inc.
// See LICENSE for copying information.

package cmd

import (
	"encoding/base64"
	"io"
	"net/http"

	xhttp "storj.io/minio/cmd/http"
	"storj.io/minio/pkg/etag"
	"storj.io/minio/pkg/hash"
)

// requestChecksumHeaders are the request headers that declare a checksum of
// the request body, in the order in which they are validated.
var requestChecksumHeaders = [...]struct {
	header    string
	algorithm hash.Algorithm
}{
	{xhttp.ContentMD5, hash.AlgorithmMD5},
	{xhttp.AmzChecksumCRC32, hash.AlgorithmCRC32},
	{xhttp.AmzChecksumCRC32C, hash.AlgorithmCRC32C},
	{xhttp.AmzChecksumCRC64NVME, hash.AlgorithmCRC64NVME},
	{xhttp.AmzChecksumSHA1, hash.AlgorithmSHA1},
	{xhttp.AmzChecksumSHA256, hash.AlgorithmSHA256},
}

// verifyRequestChecksums wraps the request body in a reader that verifies the
// checksums declared by the Content-MD5 and X-Amz-Checksum-* headers. It
// returns ErrMissingContentMD5 when the request declares no checksum and
// ErrInvalidDigest when a declared checksum is malformed.
//
// The returned body must be read to EOF and passed to verifyBodyChecksums
// before the request is acted on.
func verifyRequestChecksums(r *http.Request) (*hash.ChecksumReader, APIErrorCode) {
	checksums := make(map[hash.Algorithm][]byte)
	for _, h := range requestChecksumHeaders {
		values, ok := r.Header[h.header]
		if !ok {
			continue
		}
		if len(values) != 1 {
			return nil, ErrInvalidDigest
		}

		var sum []byte
		if h.algorithm == hash.AlgorithmMD5 {
			md5Sum, err := etag.FromContentMD5(r.Header)
			if err != nil {
				return nil, ErrInvalidDigest
			}
			sum = md5Sum
		} else {
			var err error
			sum, err = base64.StdEncoding.Strict().DecodeString(values[0])
			if err != nil || len(sum) != h.algorithm.DigestLen() {
				return nil, ErrInvalidDigest
			}
		}
		checksums[h.algorithm] = sum
	}

	if len(checksums) == 0 {
		return nil, ErrMissingContentMD5
	}

	body := hash.NewChecksumReader(r.Body, checksums)
	r.Body = io.NopCloser(body)
	return body, ErrNone
}

// verifyBodyChecksums reads body to EOF and verifies the checksums declared by
// the request. body must come from verifyRequestChecksums.
func verifyBodyChecksums(body *hash.ChecksumReader) error {
	if _, err := io.Copy(io.Discard, body); err != nil {
		return err
	}
	return body.Verify()
}
