namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/*
 * Parameters for tweakable block ciphers.
 */
public partial class TweakableBlockCipherParameters : ICipherParameters {
	private readonly byte[] tweak;

	private readonly KeyParameter key;

	public TweakableBlockCipherParameters(KeyParameter key, byte[] tweak) {
		this.key = key;
		this.tweak = Arrays.Clone(tweak);
	}

	/*
	 * Gets the key.
	 *
	 * @return the key to use, or <code>null</code> to use the current key.
	 */
	public virtual KeyParameter Key {
		get {
			return key;
		}
	}

	/*
	 * Gets the tweak value.
	 *
	 * @return the tweak to use, or <code>null</code> to use the current tweak.
	 */
	public virtual byte[] Tweak {
		get {
			return tweak;
		}
	}
}
