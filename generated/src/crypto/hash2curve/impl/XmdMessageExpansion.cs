namespace Org.BouncyCastle.Crypto.Hash2curve.Impl;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DigestFactory = Org.BouncyCastle.Crypto.Utilities.DigestFactory;
using H2cUtils = Org.BouncyCastle.Crypto.Hash2curve.H2cUtils;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using IMessageExpansion = Org.BouncyCastle.Crypto.Hash2curve.IMessageExpansion;

/*
 * XmdMessageExpansion is an implementation of the MessageExpansion interface, used to expand a
 * given message to a specified length in bytes while following cryptographic domain separation
 * principles. The implementation uses a selected hash function to achieve the expansion.
 */
public partial class XmdMessageExpansion : IMessageExpansion {
	/* The Digest function for this instance */
	private readonly IDigest digest;

	/* The input block size of the selected hash algorithm */
	private readonly int s;

	/* The size in bytes of hash outputs */
	private readonly int hashOutputBytes;

	/*
	 * Constructs an XmdMessageExpansion instance capable of performing cryptographic message expansion
	 * using the specified digest algorithm, security parameter, and custom input block size parameter.
	 * The security of the curve's operations is validated against the output size of the digest
	 * algorithm.
	 *
	 * @param digest the cryptographic digest algorithm to be used
	 * @param k the security parameter defining the required minimum security strength, in bits
	 * @param s the input block size parameter for the cryptographic digest algorithm
	 * @throws IllegalArgumentException if the hash output size is too small for the specified security
	 * level, or the digest is neither Memoable nor one DigestFactory can clone
	 */
	public XmdMessageExpansion(IDigest digest, int k, int s) {
		// fails here, rather than on first use, for a digest that cannot be copied
		CopyOf(digest);
		this.digest = digest;
		this.s = s;
		this.hashOutputBytes = digest.GetDigestSize();
		if (this.hashOutputBytes < (int)JavaMath.Ceil((double)(k * 2) / 8)) {
			throw new System.ArgumentException("Hash output size is too small for the security level of the curve");
		}
	}

	/*
	 * Constructs an XmdMessageExpansion instance with the given digest algorithm and security
	 * parameter.
	 *
	 * @param digest the cryptographic digest algorithm to be used
	 * @param k the security parameter defining the required minimum security strength
	 */
	public XmdMessageExpansion(IExtendedDigest digest, int k) : this(digest, k, GetInputBlockSize(digest)) {
	}

	/*
	 * Determines the input block size for a given cryptographic digest algorithm.
	 *
	 * @param digest the cryptographic digest algorithm whose input block size is to be determined
	 * @return the input block size in bits for the provided digest algorithm
	 * @throws IllegalArgumentException if the provided digest algorithm is not supported or has an
	 * illegal configuration
	 */
	private static int GetInputBlockSize(IExtendedDigest digest) {
		return digest.GetByteLength() * 8;
	}

	/*
	 * Expands a given input message to a fixed-length output, using a cryptographic digest and
	 * additional parameters such as domain separation tag (DST) and desired output length. This method
	 * is compliant with hash-to-curve message expansion defined in certain cryptographic algorithms and
	 * standards.
	 *
	 * @param msg the input message to be expanded
	 * @param dst the domain separation tag used to isolate cryptographic domains
	 * @param lenInBytes the desired byte-length of the output message
	 * @return the byte array resulting from the message expansion process
	 * @throws IllegalArgumentException if ell exceeds 255, lenInBytes exceeds 65535, or dst length is
	 * greater than 255
	 */
	public virtual byte[] ExpandMessage(byte[] msg, byte[] dst, int lenInBytes) {
		int ell = (int)JavaMath.Ceil((double)lenInBytes / this.hashOutputBytes);
		if (ell > 255) {
			throw new System.ArgumentException("Ell parameter must not be greater than 255. Current value = " + ell);
		}
		if (lenInBytes > 65535) {
			throw new System.ArgumentException("Output size must not be greater than 65535. Current value = " + lenInBytes);
		}
		if (dst.Length > 255) {
			throw new System.ArgumentException("DST size must not be greater than 255. Current value = " + dst.Length);
		}
		byte[] dstPrime = Arrays.Concatenate(dst, H2cUtils.I2osp(dst.Length, 1));
		byte[] zPad = H2cUtils.I2osp(0, this.s / 8);
		byte[] libStr = H2cUtils.I2osp(lenInBytes, 2);
		byte[] msgPrime = Arrays.Concatenate(new byte[][] { zPad, msg, libStr, H2cUtils.I2osp(0, 1), dstPrime });
		byte[][] b = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(ell + 1, this.hashOutputBytes);
		b[0] = this.Hash(msgPrime);
		b[1] = this.Hash(Arrays.Concatenate(b[0], H2cUtils.I2osp(1, 1), dstPrime));
		byte[] uniformBytes = Arrays.Clone(b[1]);
		for (int i = 2; i <= ell; i++) {
			b[i] = this.Hash(Arrays.Concatenate(H2cUtils.Xor(b[0], b[i - 1]), H2cUtils.I2osp(i, 1), dstPrime));
			uniformBytes = Arrays.Concatenate(uniformBytes, b[i]);
		}
		return Arrays.CopyOfRange(uniformBytes, 0, lenInBytes);
	}

	/*
	 * Returns an independent copy of a digest, so that concurrent calls do not share state.
	 *
	 * @param digest the digest to copy
	 * @return the copy
	 * @throws IllegalArgumentException if the digest is neither Memoable nor one DigestFactory can
	 * clone
	 */
	private static IDigest CopyOf(IDigest digest) {
		if (digest is IMemoable) {
			return (IDigest)((IMemoable)digest).Copy();
		}
		return DigestFactory.CloneDigest(digest);
	}

	/*
	 * Calculates a hash over a message
	 *
	 * @param message message
	 * @return hash value
	 */
	private byte[] Hash(byte[] message) {
		IDigest digestInstance = CopyOf(this.digest);
		digestInstance.BlockUpdate(message, 0, message.Length);
		byte[] hashResult = new byte[this.digest.GetDigestSize()];
		digestInstance.DoFinal(hashResult, 0);
		return hashResult;
	}
}
