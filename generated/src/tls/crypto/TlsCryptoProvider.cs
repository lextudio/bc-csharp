namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>Interface that provider's of TlsCrypto implementations need to conform to.</summary>
public partial interface ITlsCryptoProvider {
	/// <summary>
	/// Create a TlsCrypto using the passed in sources of entropy for key material and nonce generation.
	/// </summary>
	/// <param name="random">SecureRandom for generating key material and seeds for nonce generation.</param>
	/// <returns>a TlsCrypto.</returns>
	ITlsCrypto Create(SecureRandom random);

	/// <summary>Create a TlsCrypto using the passed in sources of entropy for keys and nonces.</summary>
	/// <param name="keyRandom">SecureRandom for generating key material.</param>
	/// <param name="nonceRandom">SecureRandom for generating nonces.</param>
	/// <returns>a TlsCrypto.</returns>
	ITlsCrypto Create(SecureRandom keyRandom, SecureRandom nonceRandom);
}
