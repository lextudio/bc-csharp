namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial interface IPgpContentVerifier {
	OutputStream OutputStream { get; }

	int HashAlgorithm { get; }

	int KeyAlgorithm { get; }

	long KeyID { get; }

	/// <param name="expected">expected value of the signature on the data.</param>
	/// <returns>true if the signature verifies, false otherwise</returns>
	bool Verify(byte[] expected);
}
