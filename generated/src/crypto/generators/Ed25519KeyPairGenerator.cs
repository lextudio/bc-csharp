namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class Ed25519KeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters parameters) {
		this.random = parameters.Random;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("Ed25519KeyGen", 128, null, CryptoServicePurpose.KEYGEN));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		Ed25519PrivateKeyParameters privateKey = new Ed25519PrivateKeyParameters(random);
		Ed25519PublicKeyParameters publicKey = privateKey.GeneratePublicKey();
		return new AsymmetricCipherKeyPair(publicKey, privateKey);
	}
}
