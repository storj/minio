// Copyright (C) 2026 Storj Labs, Inc.
// See LICENSE for copying information.

package hash

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"testing"
)

func TestChecksumReader(t *testing.T) {
	data := []byte("123456789")

	// Checksums of "123456789" from the CRC catalogue and the SHA test vectors.
	checksums := map[Algorithm][]byte{
		AlgorithmMD5:       mustDecodeChecksum(t, "JfnnlDI7RTiF9RgfG2JNCw=="),
		AlgorithmCRC32:     mustDecodeChecksum(t, "y/Q5Jg=="),
		AlgorithmCRC32C:    mustDecodeChecksum(t, "4waSgw=="),
		AlgorithmCRC64NVME: mustDecodeChecksum(t, "rosUhgp5mIg="),
		AlgorithmSHA1:      mustDecodeChecksum(t, "98O8HYCOBHMq32eZZczDTKeuNEE="),
		AlgorithmSHA256:    mustDecodeChecksum(t, "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU="),
	}

	for algorithm, checksum := range checksums {
		t.Run(algorithm.String(), func(t *testing.T) {
			r := NewChecksumReader(bytes.NewReader(data), map[Algorithm][]byte{algorithm: checksum})
			if _, err := io.Copy(io.Discard, r); err != nil {
				t.Fatalf("Unexpected read error: %v", err)
			}
			if err := r.Verify(); err != nil {
				t.Fatalf("Unexpected verification error: %v", err)
			}
		})
	}
}

func TestChecksumReaderMismatch(t *testing.T) {
	data := []byte("123456789")
	wrong := map[Algorithm][]byte{
		AlgorithmCRC32: mustDecodeChecksum(t, "AAAAAA=="),
	}

	r := NewChecksumReader(bytes.NewReader(data), wrong)
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatalf("Unexpected read error: %v", err)
	}

	err := r.Verify()
	var mismatch ChecksumMismatch
	if !errors.As(err, &mismatch) {
		t.Fatalf("Expected ChecksumMismatch, got %v", err)
	}
	if mismatch.Algorithm != AlgorithmCRC32 {
		t.Fatalf("Expected algorithm %s, got %s", AlgorithmCRC32, mismatch.Algorithm)
	}
}

func mustDecodeChecksum(t *testing.T, value string) []byte {
	t.Helper()
	sum, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatalf("Failed to decode checksum %q: %v", value, err)
	}
	return sum
}
