namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;

/*
 * @deprecated use AEADParameters
 */
public partial class CcmModeParameters : AeadParameters {
	/*
	 * Base constructor.
	 *
	 * @param key key to be used by underlying cipher
	 * @param macSize macSize in bits
	 * @param nonce nonce to be used
	 * @param associatedText associated text, if any
	 */
	public CcmModeParameters(KeyParameter key, int macSize, byte[] nonce, byte[] associatedText) : base(key, macSize, nonce, associatedText) {
	}
}
