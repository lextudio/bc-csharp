namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/*
 * Interface for NewHope style key material exchange generators.
 */
public partial interface IExchangePairGenerator {
	/*
	 * Generate an exchange pair based on the sender public key.
	 *
	 * @param senderPublicKey the public key of the exchange initiator.
	 * @return An ExchangePair derived from the sender public key.
	 */
	ExchangePair GenerateExchange(AsymmetricKeyParameter senderPublicKey);
}

public sealed class IExchangePairGeneratorLambda(System.Func<AsymmetricKeyParameter, ExchangePair> body) : IExchangePairGenerator {
	public ExchangePair GenerateExchange(AsymmetricKeyParameter a0) {
		return body(a0);
	}
}
