package cti

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestUnpackSample(t *testing.T) {
	want := bytes.Repeat([]byte("harmless text for a test\n"), 40)
	// Made with: 7z a -tzip -mem=AES256 -pinfected
	good, err := base64.StdEncoding.DecodeString(aesZip)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnpackSample(good, Hash(want))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}
	if _, err := UnpackSample(good, Hash([]byte("other"))); err == nil {
		t.Error("a file with another hash was accepted")
	}
	for i := range good { // no damage may panic or give another file
		b := bytes.Clone(good)
		b[i] ^= 0xff
		if got, err := UnpackSample(b, Hash(want)); err == nil && !bytes.Equal(got, want) {
			t.Errorf("byte %d: wrong content", i)
		}
		_, _ = UnpackSample(good[:i], Hash(want))
	}
}

const aesZip = "UEsDBDMAAQBjABZBn10AAAAARwAAAOgDAAAFAAsAdC50eHQBmQcAAgBBRQMIAEGwM5+d5lqNFJcQGrBe4YCjji2BMsAzGCicfR3O/jHRGk1V44ojJfmNMm9LoULd5FwIQhA7KO+zL6RWoxqf+es2+R5GpJNVUEsBAj8DMwABAGMAFkGfXQAAAABHAAAA6AMAAAUALwAAAAAAAAAggKSBAAAAAHQudHh0CgAgAAAAAAABABgAugx3Jv6Y3QEAAAAAAAAAAAAAAAAAAAAAAZkHAAIAQUUDCABQSwUGAAAAAAEAAQBiAAAAdQAAAAAA"
