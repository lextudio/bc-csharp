namespace Org.BouncyCastle.Crypto;

using Sharpen;

public partial interface IExtendedDigest : IDigest {
	/*
	 * Return the size in bytes of the internal buffer the digest applies it's compression
	 * function to.
	 *
	 * @return byte length of the digests internal buffer.
	 */
	int GetByteLength();
}
