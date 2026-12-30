namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

/*
 * Base interface for a class that decrypts TLS secrets.
 */
public partial interface TlsCredentialedDecryptor : TlsCredentials {
	/*
	 * Decrypt the passed in cipher text using the parameters available.
	 *
	 * @param cryptoParams the parameters to use for the decryption.
	 * @param ciphertext the cipher text containing the secret.
	 * @return a TLS secret.
	 * @throws IOException on a parsing or decryption error.
	 */
	TlsSecret Decrypt(TlsCryptoParameters cryptoParams, byte[] ciphertext);
}
