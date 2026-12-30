namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial interface IPgpContentSigner {
	OutputStream GetOutputStream();

	byte[] GetSignature();

	byte[] GetDigest();

	int GetType();

	int GetHashAlgorithm();

	int GetKeyAlgorithm();

	long GetKeyID();
}
