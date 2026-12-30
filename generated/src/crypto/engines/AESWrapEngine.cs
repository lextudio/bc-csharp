namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

/*
 * an implementation of the AES Key Wrapper from the NIST Key Wrap
 * Specification.
 * <p>
 * For further details see: <a href="https://csrc.nist.gov/encryption/kms/key-wrap.pdf">https://csrc.nist.gov/encryption/kms/key-wrap.pdf</a>.
 */
public partial class AesWrapEngine : Rfc3394WrapEngine {
	/*
	 * Create a regular AESWrapEngine specifying the encrypt for wrapping, decrypt for unwrapping.
	 */
	public AesWrapEngine() : base(AesEngine.NewInstance()) {
	}

	/*
	 * Create an AESWrapEngine where the underlying cipher is (optionally) set to decrypt for wrapping, encrypt for unwrapping.
	 *
	 * @param useReverseDirection true if underlying cipher should be used in decryption mode, false otherwise.
	 */
	public AesWrapEngine(bool useReverseDirection) : base(AesEngine.NewInstance(), useReverseDirection) {
	}
}
