namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Sharpen;

public partial interface IPgpContentVerifier {
	OutputStream GetOutputStream();

	int GetHashAlgorithm();

	int GetKeyAlgorithm();

	long GetKeyID();

	/*
	 * @param expected expected value of the signature on the data.
	 * @return true if the signature verifies, false otherwise
	 */
	bool Verify(byte[] expected);
}
