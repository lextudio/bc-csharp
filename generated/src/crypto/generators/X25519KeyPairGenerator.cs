namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;

public partial class X25519KeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters parameters) {
		this.random = parameters.Random;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("X25519KeyGen", 128, null, CryptoServicePurpose.Keygen));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		X25519PrivateKeyParameters privateKey = new X25519PrivateKeyParameters(random);
		X25519PublicKeyParameters publicKey = privateKey.GeneratePublicKey();
		return new AsymmetricCipherKeyPair(publicKey, privateKey);
	}
}
