namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Interface that provider's of TlsCrypto implementations need to conform to.
 */
public partial interface ITlsCryptoProvider {
	/*
	 * Create a TlsCrypto using the passed in sources of entropy for key material and nonce generation.
	 *
	 * @param random SecureRandom for generating key material and seeds for nonce generation.
	 * @return a TlsCrypto.
	 */
	TlsCrypto Create(SecureRandom random);

	/*
	 * Create a TlsCrypto using the passed in sources of entropy for keys and nonces.
	 *
	 * @param keyRandom SecureRandom for generating key material.
	 * @param nonceRandom SecureRandom for generating nonces.
	 * @return a TlsCrypto.
	 */
	TlsCrypto Create(SecureRandom keyRandom, SecureRandom nonceRandom);
}
