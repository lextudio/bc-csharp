namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class AeadParameters : ICipherParameters {
	private byte[] associatedText;

	private byte[] nonce;

	private KeyParameter key;

	private int macSize;

	/*
	 * Base constructor.
	 *
	 * @param key key to be used by underlying cipher
	 * @param macSize macSize in bits
	 * @param nonce nonce to be used
	 */
	public AeadParameters(KeyParameter key, int macSize, byte[] nonce) : this(key, macSize, nonce, null) {
	}

	/*
	 * Base constructor.
	 *
	 * @param key key to be used by underlying cipher
	 * @param macSize macSize in bits
	 * @param nonce nonce to be used
	 * @param associatedText initial associated text, if any
	 */
	public AeadParameters(KeyParameter key, int macSize, byte[] nonce, byte[] associatedText) {
		this.key = key;
		this.nonce = Arrays.Clone(nonce);
		this.macSize = macSize;
		this.associatedText = Arrays.Clone(associatedText);
	}

	public virtual KeyParameter Key {
		get {
			return key;
		}
	}

	public virtual int MacSize {
		get {
			return macSize;
		}
	}

	public virtual byte[] GetAssociatedText() {
		return Arrays.Clone(associatedText);
	}

	public virtual byte[] GetNonce() {
		return Arrays.Clone(nonce);
	}
}
