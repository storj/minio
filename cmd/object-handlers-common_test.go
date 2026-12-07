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
	"errors"
	"net/http/httptest"
	"testing"

	xhttp "storj.io/minio/cmd/http"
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

// Tests - setDeleteMarkerErrorHeaders()
func TestSetDeleteMarkerErrorHeaders(t *testing.T) {
	testCases := []struct {
		name          string
		err           error
		wantVersionID string
		wantMarker    string
	}{
		{
			name:          "delete marker",
			err:           ObjectNotFound{Bucket: "bucket", Object: "object", VersionID: "version"},
			wantVersionID: "version",
			wantMarker:    "true",
		},
		{
			name: "missing object",
			err:  ObjectNotFound{Bucket: "bucket", Object: "object"},
		},
		{
			name: "other error",
			err:  errors.New("other"),
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			setDeleteMarkerErrorHeaders(rec, test.err)
			if got := firstHeader(rec.Header()[xhttp.AmzVersionID]); got != test.wantVersionID {
				t.Fatalf("Expected version ID %q, got %q", test.wantVersionID, got)
			}
			if got := firstHeader(rec.Header()[xhttp.AmzDeleteMarker]); got != test.wantMarker {
				t.Fatalf("Expected delete marker %q, got %q", test.wantMarker, got)
			}
		})
	}
}

func firstHeader(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
