/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package cmd

import (
	"net/http"
	"testing"
)

// Tests - canonicalizeETag()
func TestCanonicalizeETag(t *testing.T) {
	testCases := []struct {
		etag              string
		canonicalizedETag string
	}{
		{
			etag:              "\"\"\"",
			canonicalizedETag: "",
		},
		{
			etag:              "\"\"\"abc\"",
			canonicalizedETag: "abc",
		},
		{
			etag:              "abcd",
			canonicalizedETag: "abcd",
		},
		{
			etag:              "abcd\"\"",
			canonicalizedETag: "abcd",
		},
	}
	for _, test := range testCases {
		etag := canonicalizeETag(test.etag)
		if test.canonicalizedETag != etag {
			t.Fatalf("Expected %s , got %s", test.canonicalizedETag, etag)

		}
	}
}

// Tests - multipartChecksumHeaders()
func TestMultipartChecksumHeaders(t *testing.T) {
	testCases := []struct {
		name          string
		header        http.Header
		wantAlgorithm string
		wantType      string
		wantErr       APIErrorCode
	}{
		{
			name: "no checksum",
		},
		{
			name:          "algorithm",
			header:        http.Header{"X-Amz-Checksum-Algorithm": {"SHA256"}},
			wantAlgorithm: "SHA256",
			wantType:      "COMPOSITE",
		},
		{
			name:          "algorithm case",
			header:        http.Header{"X-Amz-Checksum-Algorithm": {"crc32c"}},
			wantAlgorithm: "CRC32C",
			wantType:      "COMPOSITE",
		},
		{
			name:          "CRC64NVME defaults to a full object checksum",
			header:        http.Header{"X-Amz-Checksum-Algorithm": {"CRC64NVME"}},
			wantAlgorithm: "CRC64NVME",
			wantType:      "FULL_OBJECT",
		},
		{
			name:    "full object checksum with SHA256",
			header:  http.Header{"X-Amz-Checksum-Algorithm": {"SHA256"}, "X-Amz-Checksum-Type": {"FULL_OBJECT"}},
			wantErr: ErrInvalidRequest,
		},
		{
			name:          "full object checksum with CRC32",
			header:        http.Header{"X-Amz-Checksum-Algorithm": {"CRC32"}, "X-Amz-Checksum-Type": {"FULL_OBJECT"}},
			wantAlgorithm: "CRC32",
			wantType:      "FULL_OBJECT",
		},
		{
			name:    "composite checksum with CRC64NVME",
			header:  http.Header{"X-Amz-Checksum-Algorithm": {"CRC64NVME"}, "X-Amz-Checksum-Type": {"COMPOSITE"}},
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "type without algorithm",
			header:  http.Header{"X-Amz-Checksum-Type": {"COMPOSITE"}},
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "unsupported algorithm",
			header:  http.Header{"X-Amz-Checksum-Algorithm": {"MD5"}},
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "invalid type",
			header:  http.Header{"X-Amz-Checksum-Algorithm": {"SHA256"}, "X-Amz-Checksum-Type": {"FULL"}},
			wantErr: ErrInvalidRequest,
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			algorithm, checksumType, s3Err := multipartChecksumHeaders(test.header)
			if s3Err != test.wantErr {
				t.Fatalf("Expected error %v, got %v", test.wantErr, s3Err)
			}
			if algorithm != test.wantAlgorithm {
				t.Fatalf("Expected algorithm %q, got %q", test.wantAlgorithm, algorithm)
			}
			if checksumType != test.wantType {
				t.Fatalf("Expected type %q, got %q", test.wantType, checksumType)
			}
		})
	}
}
