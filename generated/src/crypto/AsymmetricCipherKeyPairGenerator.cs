namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * interface that a public/private key pair generator should conform to.
 */
public partial interface IAsymmetricCipherKeyPairGenerator {
	/*
	 * intialise the key pair generator.
	 *
	 * @param param the parameters the key pair is to be initialised with.
	 */
	void Init(KeyGenerationParameters param);

	/*
	 * return an AsymmetricCipherKeyPair containing the generated keys.
	 *
	 * @return an AsymmetricCipherKeyPair containing the generated keys.
	 */
	AsymmetricCipherKeyPair GenerateKeyPair();
}
