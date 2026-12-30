namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/*
 * Pair for a value exchange algorithm where the responding party has no private key, such as NewHope.
 */
public partial class ExchangePair {
	private readonly AsymmetricKeyParameter publicKey;

	private readonly byte[] shared;

	/*
	 * Base constructor.
	 *
	 * @param publicKey The responding party's public key.
	 * @param shared the calculated shared value.
	 */
	public ExchangePair(AsymmetricKeyParameter publicKey, byte[] shared) {
		this.publicKey = publicKey;
		this.shared = Arrays.Clone(shared);
	}

	/*
	 * Return the responding party's public key.
	 *
	 * @return the public key calculated for the exchange.
	 */
	public virtual AsymmetricKeyParameter GetPublicKey() {
		return publicKey;
	}

	/*
	 * Return the shared value calculated with public key.
	 *
	 * @return the shared value.
	 */
	public virtual byte[] GetSharedValue() {
		return Arrays.Clone(shared);
	}
}
