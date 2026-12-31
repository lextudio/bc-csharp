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
using XmssKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.XmssKeyGenerationParameters;
using XmssParameters = Org.BouncyCastle.Crypto.Parameters.XmssParameters;

/// <summary>Key pair generator for XMSS keys.</summary>
public sealed partial class XmssKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private XmssParameters @params;

	private SecureRandom prng;

	/// <summary>Base constructor...</summary>
	public XmssKeyPairGenerator() {
	}

	public void Init(KeyGenerationParameters param) {
		XmssKeyGenerationParameters parameters = (XmssKeyGenerationParameters)param;
		this.prng = parameters.Random;
		this.@params = parameters.GetParameters();
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("XMSSKeyGen", @params.ClassicalSecurityStrength, @params, CryptoServicePurpose.Keygen));
	}

	/// <summary>Generate a new XMSS private key / public key pair.</summary>
	public AsymmetricCipherKeyPair GenerateKeyPair() {
		return XmssEngine.GenerateKeyPair(@params, prng);
	}
}
