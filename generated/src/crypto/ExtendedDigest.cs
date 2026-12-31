namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IExtendedDigest : IDigest {
	/// <summary>
	/// Return the size in bytes of the internal buffer the digest applies it's compression
	/// function to.
	/// </summary>
	/// <value>byte length of the digests internal buffer.</value>
	int ByteLength { get; }
}
