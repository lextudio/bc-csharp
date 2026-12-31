namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class AeadParameters : ICipherParameters {
	private byte[] associatedText;

	private byte[] nonce;

	private KeyParameter key;

	private int macSize;

	/// <summary>Base constructor.</summary>
	/// <param name="key">key to be used by underlying cipher</param>
	/// <param name="macSize">macSize in bits</param>
	/// <param name="nonce">nonce to be used</param>
	public AeadParameters(KeyParameter key, int macSize, byte[] nonce) : this(key, macSize, nonce, null) {
	}

	/// <summary>Base constructor.</summary>
	/// <param name="key">key to be used by underlying cipher</param>
	/// <param name="macSize">macSize in bits</param>
	/// <param name="nonce">nonce to be used</param>
	/// <param name="associatedText">initial associated text, if any</param>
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

	public virtual byte[] AssociatedText {
		get {
			return Arrays.Clone(associatedText);
		}
	}

	public virtual byte[] Nonce {
		get {
			return Arrays.Clone(nonce);
		}
	}
}
