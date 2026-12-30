namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class HqcKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SecureRandom random;

	private HqcParameters parameters;

	public virtual void Init(KeyGenerationParameters @params) {
		this.random = @params.Random;
		this.parameters = ((HqcKeyGenerationParameters)@params).Parameters;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("HQCKeyGen", parameters.GetClassicalSecurityStrength(), parameters, CryptoServicePurpose.KEYGEN));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		byte[] pk = new byte[parameters.PublicKeyBytes];
		byte[] seed = new byte[parameters.SecretKeyBytes];
		// the expansion key generation already did is handed to the private key so that its first
		// decapsulation does not repeat it
		byte[] expanded = parameters.GetEngine().GenKeyPair(pk, seed, random);
		HqcPublicKeyParameters publicKey = new HqcPublicKeyParameters(parameters, pk);
		HqcPrivateKeyParameters privateKey = new HqcPrivateKeyParameters(parameters, seed, expanded);
		Arrays.Clear(seed);
		Arrays.Clear(expanded);
		return new AsymmetricCipherKeyPair(publicKey, privateKey);
	}
}
