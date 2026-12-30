namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for a blob integrity checking operator.
 */
public partial interface IBlobVerifier {
	/*
	 * Return true if the passed in blobData calculates to the expected digest.
	 *
	 * @param blobData   bytes making up the blob.
	 * @param blobDigest the expected digest.
	 * @return true on a match, false otherwise.
	 */
	bool IsMatched(byte[] blobData, byte[] blobDigest);
}

public sealed class IBlobVerifierLambda(System.Func<byte[], byte[], bool> body) : IBlobVerifier {
	public bool IsMatched(byte[] a0, byte[] a1) {
		return body(a0, a1);
	}
}
