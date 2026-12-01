package crypto

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	DefaultKDF = KDFParams{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	os.Exit(m.Run())
}

func TestSealOpenBindsAD(t *testing.T) {
	key, _ := NewKey()
	ct, err := Seal(key, []byte("secret"), []byte("ctx-a"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := Open(key, ct, []byte("ctx-a")); err != nil || string(pt) != "secret" {
		t.Fatalf("Open = %q, %v", pt, err)
	}
	if _, err := Open(key, ct, []byte("ctx-b")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("different AD must fail, got %v", err)
	}
	other, _ := NewKey()
	if _, err := Open(other, ct, []byte("ctx-a")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong key must fail, got %v", err)
	}
}

func TestSealedBox(t *testing.T) {
	kp, _ := NewKeyPair()
	sealed, err := SealTo(kp.Public, []byte("dek"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := OpenSealed(kp.Public, kp.Private, sealed); err != nil || string(pt) != "dek" {
		t.Fatalf("OpenSealed = %q, %v", pt, err)
	}
	other, _ := NewKeyPair()
	if _, err := OpenSealed(other.Public, other.Private, sealed); err == nil {
		t.Fatal("other key pair must not open the box")
	}
}

func TestFileRoundTripAndTampering(t *testing.T) {
	data := []byte("API_KEY=abc\nDB=postgres://x\n")
	enc, err := EncryptFile(data, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncryptedFile(enc) {
		t.Fatal("missing magic")
	}
	got, err := DecryptFile(enc, "pw")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("DecryptFile = %q, %v", got, err)
	}
	if _, err := DecryptFile(enc, "wrong"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong password: %v", err)
	}
	for _, idx := range []int{9, 20, fileHeaderSize - 1, fileHeaderSize, len(enc) - 1} {
		bad := bytes.Clone(enc)
		bad[idx] ^= 1
		if _, err := DecryptFile(bad, "pw"); err == nil {
			t.Errorf("flipping byte %d was not detected", idx)
		}
	}
}

func TestKDFLimits(t *testing.T) {
	if _, err := DeriveKey("pw", make([]byte, 16), KDFParams{Time: 1, MemoryKiB: 1 << 30, Threads: 1}); err == nil {
		t.Fatal("huge memory must be rejected")
	}
}
