package fips

// Exported entry points: each runs its implementation on a native thread (see native_executor.go).

// Takes in AES_KEY_LENGTH size key,
// returns (ciphertet, tag, iv)
func AesEncrypt(key []byte, plaintext []byte, inputIv []byte) (r0 []byte, r1 []byte, r2 []byte, r3 error) {
	runNative(func() { r0, r1, r2, r3 = aesEncryptNative(key, plaintext, inputIv) })
	return
}

func AesDecryptWithBuffer(key, ciphertext, tag, iv []byte, buf *[]byte) (r0 error) {
	runNative(func() { r0 = aesDecryptWithBufferNative(key, ciphertext, tag, iv, buf) })
	return
}

func AesDecrypt(key []byte, ciphertext []byte, tag []byte, iv []byte) (r0 []byte, r1 error) {
	runNative(func() { r0, r1 = aesDecryptNative(key, ciphertext, tag, iv) })
	return
}

// key, public
func GenerateEcKey(ktype keyType, usage keyUsage) (r0 []byte, r1 []byte, r2 error) {
	runNative(func() { r0, r1, r2 = generateEcKeyNative(ktype, usage) })
	return
}

// takes in ec key, returns `public key []byte`
func EcKeyToPublic(key []byte, ktype keyType, usage keyUsage) (r0 []byte, r1 error) {
	runNative(func() { r0, r1 = ecKeyToPublicNative(key, ktype, usage) })
	return
}

// takes in 2 keys, double seals and returns ciphertext
func HybridSeal(curve25519Pub []byte, nistp256Pub []byte, plaintext []byte, useFipsDerivation bool) (r0 []byte, r1 error) {
	runNative(func() { r0, r1 = hybridSealNative(curve25519Pub, nistp256Pub, plaintext, useFipsDerivation) })
	return
}

func HybridUnseal(curve25519Key []byte, nistp256Key []byte, ciphertext []byte, useFipsDerivation bool) (r0 []byte, r1 error) {
	runNative(func() { r0, r1 = hybridUnsealNative(curve25519Key, nistp256Key, ciphertext, useFipsDerivation) })
	return
}

// HybridDeriveDecryptionKey computes the derived AES key needed to decrypt ciphertext, but doesn't fully decrypt it.
// It takes the same keys and ciphertext as HybridUnseal.
func HybridDeriveDecryptionKey(curve25519Key []byte, nistp256Key []byte, ciphertext []byte, useFipsDerivation bool) (r0 []byte, r1 error) {
	runNative(func() {
		r0, r1 = hybridDeriveDecryptionKeyNative(curve25519Key, nistp256Key, ciphertext, useFipsDerivation)
	})
	return
}

func HybridSign(curve25519_key, nistp256_key, message []byte) (r0 []byte, r1 error) {
	runNative(func() { r0, r1 = hybridSignNative(curve25519_key, nistp256_key, message) })
	return
}

func HybridVerify(curve25519_pub, nistp256_pub, signature, message []byte) (r0 bool, r1 error) {
	runNative(func() { r0, r1 = hybridVerifyNative(curve25519_pub, nistp256_pub, signature, message) })
	return
}

func HybridBoxEncrypt(curve25519Private, curve25519Public, nistP256Private, nistP256Public, plaintext []byte, useFipsDerivation bool) (r0 []byte, r1 error) {
	runNative(func() {
		r0, r1 = hybridBoxEncryptNative(curve25519Private, curve25519Public, nistP256Private, nistP256Public, plaintext, useFipsDerivation)
	})
	return
}

func HybridBoxDecrypt(curve25519Private, curve25519Public, nistP256Private, nistP256Public, ciphertext []byte, useFipsDerivation bool) (r0 []byte, r1 error) {
	runNative(func() {
		r0, r1 = hybridBoxDecryptNative(curve25519Private, curve25519Public, nistP256Private, nistP256Public, ciphertext, useFipsDerivation)
	})
	return
}
