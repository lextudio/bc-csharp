namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>Interface for NewHope style key material exchange generators.</summary>
public partial interface IExchangePairGenerator {
	/// <summary>Generate an exchange pair based on the sender public key.</summary>
	/// <param name="senderPublicKey">the public key of the exchange initiator.</param>
	/// <returns>An ExchangePair derived from the sender public key.</returns>
	ExchangePair GenerateExchange(AsymmetricKeyParameter senderPublicKey);
}

public sealed class IExchangePairGeneratorLambda(System.Func<AsymmetricKeyParameter, ExchangePair> body) : IExchangePairGenerator {
	public ExchangePair GenerateExchange(AsymmetricKeyParameter a0) {
		return body(a0);
	}
}
