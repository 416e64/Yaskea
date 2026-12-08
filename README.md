### Yet Another Symmetric-Key Encryption Algorithm

This is a **Proof of Concept** Python implementation of an encryption algorithm I came up with as a side project.

It's a **stream cipher** that encrypts an arbitrary number of bytes (streams of 1–N bytes), aiming to achieve strong
confusion and diffusion effects.

#### Requirements

- Python 3.10+

It encrypts the stream twice, bidirectionally: `encryption(plain) → reversed(cipher) → encryption(cipher)`. Every byte
is processed 2 × N times (number of subkeys) by a combination of index substitution and modular addition (*key of 128
bytes / 1 block of either 0-127 or 128-255 bytes → 2 passes per data byte, 1 forward + 1 reverse; 256/2 → 4; 384/3 →
6 ...*). It's **stateful** as the state changes every byte cycle and depends on the initial state calculated on the
key/data (identical for both passes) and all subsequent cycles. Decryption is the reverse of the encryption process.

### *WARNING!* - Do NOT use it in production environments as of this pure form:

- It hasn't received any formal review or cryptanalysis
- It doesn't prioritize efficiency or security against attacks like Side-Channel
- It doesn't provide authentication
- It doesn't implement a nonce system or key derivation

**Suggestions and Improvements are welcomed!**