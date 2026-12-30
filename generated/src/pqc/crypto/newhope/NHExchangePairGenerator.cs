namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ExchangePair = Org.BouncyCastle.Pqc.Crypto.ExchangePair;
using IExchangePairGenerator = Org.BouncyCastle.Pqc.Crypto.IExchangePairGenerator;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class NHExchangePairGenerator : IExchangePairGenerator {
	private readonly SecureRandom random;

	public NHExchangePairGenerator(SecureRandom random) {
		this.random = random;
	}

	public virtual ExchangePair GenerateExchange(AsymmetricKeyParameter senderPublicKey) {
		NHPublicKeyParameters pubKey = (NHPublicKeyParameters)senderPublicKey;
		byte[] sharedValue = new byte[NewHope.AGREEMENT_SIZE];
		byte[] publicKeyValue = new byte[NewHope.SENDB_BYTES];
		NewHope.SharedB(random, sharedValue, publicKeyValue, pubKey.pubData);
		return new ExchangePair(new NHPublicKeyParameters(publicKeyValue), sharedValue);
	}
}
