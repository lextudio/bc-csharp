namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SlhDsaEngine = Org.BouncyCastle.Crypto.Signers.SlhDsa.SlhDsaEngine;
using SlhDsaKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaKeyGenerationParameters;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;

public partial class SlhDsaKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SecureRandom random;

	private SlhDsaParameters parameters;

	public virtual void Init(KeyGenerationParameters param) {
		random = param.Random;
		parameters = ((SlhDsaKeyGenerationParameters)param).Parameters;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("SLH-DSAKeyGen", parameters.GetClassicalSecurityStrength(), parameters, CryptoServicePurpose.KEYGEN));
	}

	public virtual AsymmetricCipherKeyPair InternalGenerateKeyPair(byte[] skSeed, byte[] skPrf, byte[] pkSeed) {
		return SlhDsaEngine.ImplGenerateKeyPair(parameters, skSeed, skPrf, pkSeed);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		byte[] skSeed = Sec_rand(parameters.GetN());
		byte[] skPrf = Sec_rand(parameters.GetN());
		byte[] pkSeed = Sec_rand(parameters.GetN());
		// the private key holds its own copies of the seeds
		AsymmetricCipherKeyPair kp = SlhDsaEngine.ImplGenerateKeyPair(parameters, skSeed, skPrf, pkSeed);
		Arrays.Clear(skSeed);
		Arrays.Clear(skPrf);
		return kp;
	}

	private byte[] Sec_rand(int n) {
		byte[] rv = new byte[n];
		random.NextBytes(rv);
		return rv;
	}
}
