namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;

public partial class Dstu4145KeyPairGenerator : ECKeyPairGenerator {
	public override AsymmetricCipherKeyPair GenerateKeyPair() {
		AsymmetricCipherKeyPair pair = base.GenerateKeyPair();
		ECPublicKeyParameters pub = (ECPublicKeyParameters)pair.Public;
		ECPrivateKeyParameters priv = (ECPrivateKeyParameters)pair.Private;
		pub = new ECPublicKeyParameters(pub.Q.Negate(), pub.Parameters);
		return new AsymmetricCipherKeyPair(pub, priv);
	}
}
