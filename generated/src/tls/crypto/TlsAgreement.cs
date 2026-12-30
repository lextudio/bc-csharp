namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for ephemeral key agreement calculator.
 */
public partial interface TlsAgreement {
	/*
	 * Generate an ephemeral key pair, returning the encoding of the public key.
	 *
	 * @return a byte encoding of the public key.
	 * @throws IOException in case of error.
	 */
	byte[] GenerateEphemeral();

	/*
	 * Pass in the public key for the peer to the agreement calculator.
	 *
	 * @param peerValue a byte encoding of the peer public key.
	 * @throws IOException in case of error.
	 */
	void ReceivePeerValue(byte[] peerValue);

	/*
	 * Calculate the agreed secret based on the calculator's current state.
	 * @return the calculated secret.
	 * @throws IOException in case of error.
	 */
	TlsSecret CalculateSecret();
}
