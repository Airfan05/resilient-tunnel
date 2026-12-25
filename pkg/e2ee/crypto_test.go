package e2ee

import (
	"bytes"
	"testing"
)

func TestCipherEncryptDecrypt(t *testing.T) {
	secret := "super-secure-tunnel-key-12345"
	cipher, err := NewCipher(secret)
	if err != nil {
		t.Fatalf("Failed to create cipher: %v", err)
	}

	original := []byte("Sensitive payload: POST /stripe/webhook credit_card=secret")
	nonce, ciphertext, err := cipher.Encrypt(original)
	if err != nil {
		t.Fatalf("Failed to encrypt: %v", err)
	}

	if bytes.Equal(original, ciphertext) {
		t.Fatal("Ciphertext should not equal original plaintext")
	}

	decrypted, err := cipher.Decrypt(nonce, ciphertext)
	if err != nil {
		t.Fatalf("Failed to decrypt: %v", err)
	}

	if !bytes.Equal(original, decrypted) {
		t.Fatalf("Expected decrypted %s, got %s", string(original), string(decrypted))
	}

	// Test tampering failure
	ciphertext[0] ^= 0xFF
	_, err = cipher.Decrypt(nonce, ciphertext)
	if err == nil {
		t.Fatal("Expected error when decrypting tampered ciphertext")
	}
}
