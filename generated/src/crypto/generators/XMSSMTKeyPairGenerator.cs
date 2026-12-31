namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using XmssEngine = Org.BouncyCastle.Crypto.Signers.Xmss.XmssEngine;
using XmssmtKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtKeyGenerationParameters;
using XmssmtParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtParameters;

/// <summary>Key pair generator for XMSS^MT keys.</summary>
public sealed partial class XmssmtKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private XmssmtParameters @params;

	private SecureRandom prng;

	/// <summary>Base constructor...</summary>
	public XmssmtKeyPairGenerator() {
	}

	public void Init(KeyGenerationParameters param) {
		XmssmtKeyGenerationParameters parameters = (XmssmtKeyGenerationParameters)param;
		this.prng = parameters.Random;
		this.@params = parameters.GetParameters();
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("XMSSMTKeyGen", @params.ClassicalSecurityStrength, @params, CryptoServicePurpose.Keygen));
	}

	/// <summary>Generate a new XMSSMT private key / public key pair.</summary>
	public AsymmetricCipherKeyPair GenerateKeyPair() {
		return XmssEngine.GenerateMTKeyPair(@params, prng);
	}
}
