namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for thread safe signature verified objects.
 */
public partial interface IPgpSignatureVerifier {
	/*
	 * Return the signature type.
	 *
	 * @return signature type.
	 */
	int GetSignatureType();

	/*
	 * Return if the signature verifies or not.
	 *
	 * @return true if verifies, false otherwise.
	 * @throws PGPException on signature processing failure.
	 */
	bool IsVerified();
}
