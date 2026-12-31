namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for a blob integrity checking operator.</summary>
public partial interface IBlobVerifier {
	/// <summary>Return true if the passed in blobData calculates to the expected digest.</summary>
	/// <param name="blobData">bytes making up the blob.</param>
	/// <param name="blobDigest">the expected digest.</param>
	/// <returns>true on a match, false otherwise.</returns>
	bool IsMatched(byte[] blobData, byte[] blobDigest);
}

public sealed class IBlobVerifierLambda(System.Func<byte[], byte[], bool> body) : IBlobVerifier {
	public bool IsMatched(byte[] a0, byte[] a1) {
		return body(a0, a1);
	}
}
