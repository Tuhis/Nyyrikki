package sshtarget

import (
	"crypto/rand"

	"golang.org/x/crypto/ssh"
)

// signCert signs c as given. ssh.Certificate.SignCert refuses to sign a
// certificate without principals (x/crypto v0.60.0), but a host can
// present one made elsewhere, so the tests must be able to make it.
func signCert(c *ssh.Certificate, authority ssh.Signer) error {
	c.Nonce = make([]byte, 32)
	if _, err := rand.Read(c.Nonce); err != nil {
		return err
	}
	c.SignatureKey, c.Signature = authority.PublicKey(), nil
	// The signature covers everything before the signature field, which is
	// the last one and, when empty, is only its 4-byte length.
	b := c.Marshal()
	sig, err := authority.Sign(rand.Reader, b[:len(b)-4])
	if err != nil {
		return err
	}
	c.Signature = sig
	return nil
}
