// Copyright (C) 2026 Storj Labs, Inc.
// See LICENSE for copying information.

package hash

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
)

// crc64NVMEPolynomial is the polynomial of CRC-64/NVME, which is not one of
// the variants exported by hash/crc64.
const crc64NVMEPolynomial = 0x9a6c9329ac4bc9b5

// checksumAlgorithmOrder is the order in which checksums are validated.
var checksumAlgorithmOrder = [...]Algorithm{
	AlgorithmMD5,
	AlgorithmCRC32,
	AlgorithmCRC32C,
	AlgorithmCRC64NVME,
	AlgorithmSHA1,
	AlgorithmSHA256,
}

// ChecksumMismatch is returned when the checksum of read data does not match
// the expected checksum.
type ChecksumMismatch struct {
	Algorithm  Algorithm
	Expected   []byte
	Calculated []byte
}

// Error implements error.
func (e ChecksumMismatch) Error() string {
	return "checksum mismatch for " + e.Algorithm.String() + ": Expected " +
		base64.StdEncoding.EncodeToString(e.Expected) + " does not match calculated " +
		base64.StdEncoding.EncodeToString(e.Calculated)
}

type expectedChecksum struct {
	algorithm Algorithm
	sum       []byte
}

// ChecksumReader computes checksums of the data read from a source and
// verifies them against expected values once the source reaches EOF.
type ChecksumReader struct {
	src      io.Reader
	hashes   []hash.Hash
	expected []expectedChecksum
	checked  bool
	err      error
}

// NewChecksumReader returns a reader that computes the checksums in expected
// while reading from src and verifies them once src reaches EOF. Callers must
// read src to EOF (for example, by copying it to io.Discard) and then call
// Verify to get the result of the verification.
func NewChecksumReader(src io.Reader, expected map[Algorithm][]byte) *ChecksumReader {
	r := &ChecksumReader{src: src}
	for _, algorithm := range checksumAlgorithmOrder {
		sum, ok := expected[algorithm]
		if !ok {
			continue
		}
		h := newChecksumHash(algorithm)
		if h == nil {
			continue
		}
		r.hashes = append(r.hashes, h)
		r.expected = append(r.expected, expectedChecksum{algorithm: algorithm, sum: sum})
	}
	return r
}

// Read implements io.Reader.
func (r *ChecksumReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	for _, h := range r.hashes {
		_, _ = h.Write(p[:n])
	}
	if err == io.EOF && !r.checked {
		r.checked = true
		for i, h := range r.hashes {
			if sum := h.Sum(nil); !bytes.Equal(sum, r.expected[i].sum) {
				r.err = ChecksumMismatch{
					Algorithm:  r.expected[i].algorithm,
					Expected:   r.expected[i].sum,
					Calculated: sum,
				}
				break
			}
		}
	}
	return n, err
}

// Verify returns the first checksum mismatch found after the source reached
// EOF, or nil if the checksums matched.
func (r *ChecksumReader) Verify() error {
	return r.err
}

func newChecksumHash(algorithm Algorithm) hash.Hash {
	switch algorithm {
	case AlgorithmMD5:
		return md5.New()
	case AlgorithmCRC32:
		return crc32.NewIEEE()
	case AlgorithmCRC32C:
		return crc32.New(crc32.MakeTable(crc32.Castagnoli))
	case AlgorithmCRC64NVME:
		return crc64.New(crc64.MakeTable(crc64NVMEPolynomial))
	case AlgorithmSHA1:
		return sha1.New()
	case AlgorithmSHA256:
		return sha256.New()
	default:
		return nil
	}
}
