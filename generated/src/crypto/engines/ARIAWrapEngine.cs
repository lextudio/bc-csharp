namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

/*
 * an implementation of the ARIA Key Wrapper from the NIST Key Wrap
 * Specification.
 * <p>
 * For further details see: <a href="https://csrc.nist.gov/encryption/kms/key-wrap.pdf">https://csrc.nist.gov/encryption/kms/key-wrap.pdf</a>.
 */
public partial class AriaWrapEngine : Rfc3394WrapEngine {
	/*
	 * Create a regular ARIAWrapEngine specifying the encrypt for wrapping, decrypt for unwrapping.
	 */
	public AriaWrapEngine() : base(new AriaEngine()) {
	}

	/*
	 * Create an ARIAWrapEngine where the underlying cipher is set to decrypt for wrapping, encrypt for unwrapping.
	 *
	 * @param useReverseDirection true if underlying cipher should be used in decryption mode, false otherwise.
	 */
	public AriaWrapEngine(bool useReverseDirection) : base(new AriaEngine(), useReverseDirection) {
	}
}
