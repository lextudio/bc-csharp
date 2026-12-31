namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>Parameters for tweakable block ciphers.</summary>
public partial class TweakableBlockCipherParameters : ICipherParameters {
	private readonly byte[] tweak;

	private readonly KeyParameter key;

	public TweakableBlockCipherParameters(KeyParameter key, byte[] tweak) {
		this.key = key;
		this.tweak = Arrays.Clone(tweak);
	}

	/// <summary>Gets the key.</summary>
	/// <returns>the key to use, or <c>null</c> to use the current key.</returns>
	public virtual KeyParameter Key {
		get {
			return key;
		}
	}

	/// <summary>Gets the tweak value.</summary>
	/// <returns>the tweak to use, or <c>null</c> to use the current tweak.</returns>
	public virtual byte[] Tweak {
		get {
			return tweak;
		}
	}
}
