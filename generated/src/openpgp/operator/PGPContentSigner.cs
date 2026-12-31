namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial interface IPgpContentSigner {
	OutputStream OutputStream { get; }

	byte[] Signature { get; }

	byte[] Digest { get; }

	int GetType();

	int HashAlgorithm { get; }

	int KeyAlgorithm { get; }

	long KeyID { get; }
}
