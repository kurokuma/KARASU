package cti

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // the WinZip AES format is defined with it
	"encoding/binary"
	"errors"
	"io"
)

// SamplePassword is what malware repositories encrypt their archives with. It
// keeps scanners from touching a file on its way; it is not a secret.
const SamplePassword = "infected"

var errArchive = errors.New("archive")

// UnpackSample returns the file with the given SHA-256 from an archive that is
// encrypted in the WinZip AES format. It works in memory only.
func UnpackSample(b []byte, sha string) ([]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, errArchive
	}
	for _, f := range z.File[:min(len(z.File), 20)] {
		if raw, err := openAES(b, f); err == nil && Hash(raw) == sha {
			return raw, nil
		}
	}
	return nil, errArchive
}

func openAES(b []byte, f *zip.File) ([]byte, error) {
	var strength byte
	var method uint16
	for x := f.Extra; len(x) >= 4; { // 0x9901: version, "AE", strength, real method
		id, n := binary.LittleEndian.Uint16(x), int(binary.LittleEndian.Uint16(x[2:]))
		if n > len(x)-4 {
			break
		}
		if id == 0x9901 && n >= 7 {
			strength, method = x[8], binary.LittleEndian.Uint16(x[9:])
		}
		x = x[4+n:]
	}
	if f.Method != 99 || strength < 1 || strength > 3 {
		return nil, errArchive
	}
	off, err := f.DataOffset()
	if err != nil || off < 0 {
		return nil, errArchive
	}
	data, err := cut(b, uint64(off), f.CompressedSize64)
	salt, size := 4+4*int(strength), 8+8*int(strength)
	if err != nil || len(data) < salt+2+10 {
		return nil, errArchive
	}
	key, err := pbkdf2.Key(sha1.New, SamplePassword, data[:salt], 1000, 2*size+2)
	if err != nil {
		return nil, err
	}
	body, sum := data[salt+2:len(data)-10], data[len(data)-10:]
	mac := hmac.New(sha1.New, key[size:2*size])
	mac.Write(body)
	if !bytes.Equal(key[2*size:], data[salt:salt+2]) || !hmac.Equal(mac.Sum(nil)[:10], sum) {
		return nil, errArchive
	}
	block, err := aes.NewCipher(key[:size])
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(body))
	var count, pad [aes.BlockSize]byte
	for i := 0; i < len(body); i += aes.BlockSize { // CTR with a little-endian counter from 1
		binary.LittleEndian.PutUint64(count[:], uint64(i/aes.BlockSize+1))
		cipher.Block(block).Encrypt(pad[:], count[:])
		for j := i; j < min(i+aes.BlockSize, len(body)); j++ {
			plain[j] = body[j] ^ pad[j-i]
		}
	}
	var r io.Reader = bytes.NewReader(plain)
	switch method {
	case zip.Store:
	case zip.Deflate:
		r = flate.NewReader(r)
	default:
		return nil, errArchive
	}
	out, err := io.ReadAll(io.LimitReader(r, MaxSample+1))
	if err != nil || len(out) > MaxSample {
		return nil, errArchive
	}
	return out, nil
}
