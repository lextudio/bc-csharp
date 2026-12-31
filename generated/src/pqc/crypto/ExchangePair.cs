namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// Pair for a value exchange algorithm where the responding party has no private key, such as NewHope.
/// </summary>
public partial class ExchangePair {
	private readonly AsymmetricKeyParameter publicKey;

	private readonly byte[] shared;

	/// <summary>Base constructor.</summary>
	/// <param name="publicKey">The responding party's public key.</param>
	/// <param name="shared">the calculated shared value.</param>
	public ExchangePair(AsymmetricKeyParameter publicKey, byte[] shared) {
		this.publicKey = publicKey;
		this.shared = Arrays.Clone(shared);
	}

	/// <summary>Return the responding party's public key.</summary>
	/// <value>the public key calculated for the exchange.</value>
	public virtual AsymmetricKeyParameter PublicKey {
		get {
			return publicKey;
		}
	}

	/// <summary>Return the shared value calculated with public key.</summary>
	/// <value>the shared value.</value>
	public virtual byte[] SharedValue {
		get {
			return Arrays.Clone(shared);
		}
	}
}
