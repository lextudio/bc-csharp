namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsStreamSigner = Org.BouncyCastle.Tls.Crypto.TlsStreamSigner;

/*
 * Support interface for generating a signature based on our private credentials.
 */
public partial interface TlsCredentialedSigner : TlsCredentials {
	/*
	 * Generate a signature against the passed in hash.
	 *
	 * @param hash a message digest calculated across the message the signature is to apply to.
	 * @return an encoded signature.
	 * @throws IOException if the hash cannot be processed, or there is an issue with the private credentials.
	 */
	byte[] GenerateRawSignature(byte[] hash);

	/*
	 * Return the algorithm IDs for the signature algorithm and the associated hash it uses.
	 *
	 * @return the full algorithm details for the signature.
	 */
	global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm SignatureAndHashAlgorithm { get; }

	TlsStreamSigner GetStreamSigner();
}
