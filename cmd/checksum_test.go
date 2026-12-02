// Copyright (C) 2026 Storj Labs, Inc.
// See LICENSE for copying information.

package cmd

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	stdhash "hash"
	"hash/crc32"
	"hash/crc64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	xhttp "storj.io/minio/cmd/http"
	"storj.io/minio/pkg/auth"
	"storj.io/minio/pkg/hash"
)

// TestAPIRequestChecksums verifies that the handlers requiring an integrity
// header accept and verify Content-MD5 and every supported X-Amz-Checksum-*
// header.
func TestAPIRequestChecksums(t *testing.T) {
	ExecObjectLayerAPITest(t, testAPIRequestChecksums, []string{
		"PutObjectLegalHold",
		"PutObjectRetention",
		"DeleteMultipleObjects",
		"PutBucketLifecycle",
	})
}

func testAPIRequestChecksums(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T) {

	const legalHoldBody = `<LegalHold><Status>ON</Status></LegalHold>`
	const retentionBody = `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2030-01-01T00:00:00Z</RetainUntilDate></Retention>`
	const deleteObjectsBody = `<Delete><Object><Key>test-object</Key></Object></Delete>`
	const lifecycleBody = `<LifecycleConfiguration><Rule><ID>id</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>365</Days></Expiration></Rule></LifecycleConfiguration>`

	handlers := []struct {
		name     string
		method   string
		url      string
		body     []byte
		okStatus int
	}{
		{
			name:     "PutObjectLegalHold",
			method:   http.MethodPut,
			url:      makeTestTargetURL("", bucketName, "test-object", url.Values{"legal-hold": {""}}),
			body:     []byte(legalHoldBody),
			okStatus: http.StatusNotImplemented,
		},
		{
			name:     "PutObjectRetention",
			method:   http.MethodPut,
			url:      makeTestTargetURL("", bucketName, "test-object", url.Values{"retention": {""}}),
			body:     []byte(retentionBody),
			okStatus: http.StatusNotImplemented,
		},
		{
			name:     "DeleteMultipleObjects",
			method:   http.MethodPost,
			url:      getDeleteMultipleObjectsURL("", bucketName),
			body:     []byte(deleteObjectsBody),
			okStatus: http.StatusOK,
		},
		{
			name:     "PutBucketLifecycle",
			method:   http.MethodPut,
			url:      getBucketLifecycleURL("", bucketName),
			body:     []byte(lifecycleBody),
			okStatus: http.StatusOK,
		},
	}

	for _, handler := range handlers {
		for _, testCase := range requestChecksumTestCases(handler.okStatus) {
			t.Run(instanceType+"/"+handler.name+"/"+testCase.name, func(t *testing.T) {
				var value string
				if testCase.header != "" {
					value = testCase.value(handler.body)
				}
				req := newRequestChecksumTestRequest(t, handler.method, handler.url, handler.body,
					credentials, testCase.header, value)

				rec := httptest.NewRecorder()
				apiRouter.ServeHTTP(rec, req)

				if rec.Code != testCase.wantStatus {
					t.Fatalf("Expected the response status to be %d, but found %d: %s",
						testCase.wantStatus, rec.Code, rec.Body.String())
				}
				if testCase.wantErrorCode == "" {
					return
				}

				var errResponse APIErrorResponse
				if err := xml.Unmarshal(rec.Body.Bytes(), &errResponse); err != nil {
					t.Fatalf("Failed to unmarshal error response %q: %v", rec.Body.String(), err)
				}
				if errResponse.Code != testCase.wantErrorCode {
					t.Fatalf("Expected the error code to be %q, but found %q: %s",
						testCase.wantErrorCode, errResponse.Code, rec.Body.String())
				}
			})
		}
	}
}

type requestChecksumTestCase struct {
	name          string
	header        string
	value         func([]byte) string
	wantStatus    int
	wantErrorCode string
}

func requestChecksumTestCases(okStatus int) []requestChecksumTestCase {
	valid := func(algorithm hash.Algorithm) func([]byte) string {
		return func(body []byte) string { return testRequestChecksum(algorithm, body) }
	}
	mismatched := func(algorithm hash.Algorithm) func([]byte) string {
		return func(body []byte) string {
			return testRequestChecksum(algorithm, append(bytes.Clone(body), 'x'))
		}
	}

	return []requestChecksumTestCase{
		{
			name:       "Content-MD5",
			header:     xhttp.ContentMD5,
			value:      valid(hash.AlgorithmMD5),
			wantStatus: okStatus,
		},
		{
			name:       "CRC32",
			header:     xhttp.AmzChecksumCRC32,
			value:      valid(hash.AlgorithmCRC32),
			wantStatus: okStatus,
		},
		{
			name:       "CRC32C",
			header:     xhttp.AmzChecksumCRC32C,
			value:      valid(hash.AlgorithmCRC32C),
			wantStatus: okStatus,
		},
		{
			name:       "CRC64NVME",
			header:     xhttp.AmzChecksumCRC64NVME,
			value:      valid(hash.AlgorithmCRC64NVME),
			wantStatus: okStatus,
		},
		{
			name:       "SHA1",
			header:     xhttp.AmzChecksumSHA1,
			value:      valid(hash.AlgorithmSHA1),
			wantStatus: okStatus,
		},
		{
			name:       "SHA256",
			header:     xhttp.AmzChecksumSHA256,
			value:      valid(hash.AlgorithmSHA256),
			wantStatus: okStatus,
		},
		{
			name:          "missing checksum",
			wantStatus:    http.StatusBadRequest,
			wantErrorCode: "MissingContentMD5",
		},
		{
			name:          "Content-MD5 mismatch",
			header:        xhttp.ContentMD5,
			value:         mismatched(hash.AlgorithmMD5),
			wantStatus:    http.StatusBadRequest,
			wantErrorCode: "BadDigest",
		},
		{
			name:          "CRC32 mismatch",
			header:        xhttp.AmzChecksumCRC32,
			value:         mismatched(hash.AlgorithmCRC32),
			wantStatus:    http.StatusBadRequest,
			wantErrorCode: "BadDigest",
		},
		{
			name:          "CRC32 malformed",
			header:        xhttp.AmzChecksumCRC32,
			value:         func([]byte) string { return "not base64!" },
			wantStatus:    http.StatusBadRequest,
			wantErrorCode: "InvalidDigest",
		},
		{
			name:          "CRC32 wrong length",
			header:        xhttp.AmzChecksumCRC32,
			value:         func([]byte) string { return base64.StdEncoding.EncodeToString([]byte{1, 2, 3}) },
			wantStatus:    http.StatusBadRequest,
			wantErrorCode: "InvalidDigest",
		},
	}
}

// newRequestChecksumTestRequest returns a signed request with no Content-MD5
// header and, if header is not empty, the given checksum header set to value.
func newRequestChecksumTestRequest(t *testing.T, method, urlStr string, body []byte,
	credentials auth.Credentials, header, value string) *http.Request {
	t.Helper()

	req, err := newTestRequest(method, urlStr, int64(len(body)), bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}
	req.Header.Del(xhttp.ContentMD5)
	if header != "" {
		req.Header.Set(header, value)
	}
	if err = signRequestV4(req, credentials.AccessKey, credentials.SecretKey); err != nil {
		t.Fatalf("Failed to sign request: %v", err)
	}
	return req
}

// testRequestChecksum returns the base64-encoded checksum of data.
func testRequestChecksum(algorithm hash.Algorithm, data []byte) string {
	var h stdhash.Hash
	switch algorithm {
	case hash.AlgorithmMD5:
		h = md5.New()
	case hash.AlgorithmCRC32:
		h = crc32.NewIEEE()
	case hash.AlgorithmCRC32C:
		h = crc32.New(crc32.MakeTable(crc32.Castagnoli))
	case hash.AlgorithmCRC64NVME:
		h = crc64.New(crc64.MakeTable(0x9a6c9329ac4bc9b5))
	case hash.AlgorithmSHA1:
		h = sha1.New()
	case hash.AlgorithmSHA256:
		h = sha256.New()
	default:
		panic("unsupported checksum algorithm")
	}
	_, _ = h.Write(data)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
