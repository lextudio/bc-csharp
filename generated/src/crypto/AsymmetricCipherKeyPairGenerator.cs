namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>interface that a public/private key pair generator should conform to.</summary>
public partial interface IAsymmetricCipherKeyPairGenerator {
	/// <summary>intialise the key pair generator.</summary>
	/// <param name="param">the parameters the key pair is to be initialised with.</param>
	void Init(KeyGenerationParameters param);

	/// <summary>return an AsymmetricCipherKeyPair containing the generated keys.</summary>
	/// <returns>an AsymmetricCipherKeyPair containing the generated keys.</returns>
	AsymmetricCipherKeyPair GenerateKeyPair();
}
