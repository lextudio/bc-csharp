namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;

/*
 * Base interface for a TLS signer that works on raw message digests.
 */
public partial interface TlsSigner {
	/*
	 * Generate an encoded signature based on the passed in hash.
	 *
	 * @param algorithm the signature algorithm to use.
	 * @param hash the hash calculated for the signature.
	 * @return an encoded signature.
	 * @throws IOException in case of an exception processing the hash.
	 */
	byte[] GenerateRawSignature(SignatureAndHashAlgorithm algorithm, byte[] hash);

	TlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm);
}
