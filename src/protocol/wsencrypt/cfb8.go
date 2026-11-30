package wsencrypt

import "crypto/cipher"

// cfb8 is an AES-CFB8 stream (8-bit feedback), the mode Minecraft Bedrock uses for
// its encrypted websocket. Go's standard library only ships full-block CFB (CFB128),
// which is NOT wire compatible, so CFB8 is implemented here.
//
// A cfb8 is stateful: the shift register carries over between calls, so one instance
// must be used for exactly one direction of one connection, in order.
type cfb8 struct {
	block   cipher.Block
	reg     [16]byte // shift register, initialised with the IV
	tmp     [16]byte
	decrypt bool
}

func newCFB8(block cipher.Block, iv []byte, decrypt bool) *cfb8 {
	if len(iv) != block.BlockSize() {
		panic("wsencrypt: IV length must equal the block size")
	}
	c := &cfb8{block: block, decrypt: decrypt}
	copy(c.reg[:], iv)
	return c
}

// XORKeyStream encrypts or decrypts src into dst (they may be the same slice).
func (c *cfb8) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("wsencrypt: output smaller than input")
	}
	for i, in := range src {
		c.block.Encrypt(c.tmp[:], c.reg[:])
		out := in ^ c.tmp[0]

		// Shift the register left by one byte and feed the *ciphertext* byte back in.
		copy(c.reg[:15], c.reg[1:])
		if c.decrypt {
			c.reg[15] = in
		} else {
			c.reg[15] = out
		}
		dst[i] = out
	}
}
