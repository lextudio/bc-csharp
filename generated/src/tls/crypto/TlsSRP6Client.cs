namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * Basic interface for an SRP-6 client implementation.
 */
public partial interface TlsSrp6Client {
	/*
	 * Generates the secret S given the server's credentials
	 * @param serverB The server's credentials
	 * @return Client's verification message for the server
	 * @throws IOException If server's credentials are invalid
	 */
	BigInteger CalculateSecret(BigInteger serverB);

	/*
	 * Generates client's credentials given the client's salt, identity and password
	 * @param salt The salt used in the client's verifier.
	 * @param identity The user's identity (eg. username)
	 * @param password The user's password
	 * @return Client's public value to send to server
	 */
	BigInteger GenerateClientCredentials(byte[] salt, byte[] identity, byte[] password);
}
