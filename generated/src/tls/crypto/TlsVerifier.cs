namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using DigitallySigned = Org.BouncyCastle.Tls.DigitallySigned;

/*
 * Base interface for a TLS verifier that works with signatures and either raw message digests, or
 * entire messages.
 */
public partial interface TlsVerifier {
	TlsStreamVerifier GetStreamVerifier(DigitallySigned digitallySigned);

	/*
	 * Return true if the passed in signature and hash represent a real signature.
	 *
	 * @param digitallySigned the signature object containing the signature to be verified.
	 * @param hash the hash calculated for the signature.
	 * @return true if signature verifies, false otherwise.
	 * @throws IOException in case of an exception verifying signature.
	 */
	bool VerifyRawSignature(DigitallySigned digitallySigned, byte[] hash);
}
