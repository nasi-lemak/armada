package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
	"testing"
)

// TestAgainstS3 runs the client against a real S3-compatible service, when
// one is configured (CI starts one; see .github/workflows/ci.yml):
//
//	ARMADA_S3_TEST_URL=http://127.0.0.1:7070/armada-ci/backups/
//	ARMADA_S3_TEST_ACCESS_KEY=... ARMADA_S3_TEST_SECRET_KEY=...
//
// It creates the bucket if needed, uploads, lists and deletes objects, and
// checks a wrong secret is refused by the service.
func TestAgainstS3(t *testing.T) {
	raw := os.Getenv("ARMADA_S3_TEST_URL")
	if raw == "" {
		t.Skip("set ARMADA_S3_TEST_URL (and _ACCESS_KEY, _SECRET_KEY) to test against an S3-compatible service")
	}
	ak, sk := os.Getenv("ARMADA_S3_TEST_ACCESS_KEY"), os.Getenv("ARMADA_S3_TEST_SECRET_KEY")
	c, err := New(raw, os.Getenv("ARMADA_S3_TEST_REGION"), ak, sk)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// The bucket (services answer 409 if it's there already).
	u := *c.endpoint
	u.Path = "/" + c.bucket + "/"
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), nil)
	c.sign(req, emptySHA256)
	if err := c.do(req, nil); err != nil && !strings.Contains(err.Error(), "BucketAlready") {
		t.Fatalf("create bucket: %v", err)
	}

	objects := map[string][]byte{
		"armada-2026-12-10T01-02-03Z.tar.gz.age": bytes.Repeat([]byte{0x5a}, 6<<20), // bigger than one read buffer
		"armada-2026-12-11T01-02-03Z.tar.gz":     []byte("small backup"),
	}
	for name, b := range objects {
		sum := sha256.Sum256(b)
		if err := c.Put(ctx, name, bytes.NewReader(b), int64(len(b)), hex.EncodeToString(sum[:])); err != nil {
			t.Fatalf("put %s: %v", name, err)
		}
	}
	// A body that doesn't match its declared hash is refused.
	if err := c.Put(ctx, "corrupt.tar.gz", strings.NewReader("tampered"), 8, emptySHA256); err == nil {
		t.Error("the service accepted a body that doesn't match its SHA-256")
	}
	list, err := c.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, o := range list {
		got[o.Key] = o.Size
		if o.LastModified.IsZero() {
			t.Errorf("%s: no LastModified", o.Key)
		}
	}
	for name, b := range objects {
		if got[name] != int64(len(b)) {
			t.Errorf("listed %v; want %s with %d bytes", got, name, len(b))
		}
	}
	if _, ok := got["corrupt.tar.gz"]; ok {
		t.Error("the tampered upload is listed")
	}

	bad, _ := New(raw, os.Getenv("ARMADA_S3_TEST_REGION"), ak, sk+"x")
	if _, err := bad.List(ctx); err == nil {
		t.Error("a wrong secret key was accepted")
	} else {
		t.Logf("wrong secret: %v", err)
	}

	for name := range objects {
		if err := c.Delete(ctx, name); err != nil {
			t.Errorf("delete %s: %v", name, err)
		}
	}
	if list, err := c.List(ctx); err != nil || len(list) != 0 {
		t.Errorf("after deleting: %v %v", list, err)
	}
}
