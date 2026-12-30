namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using IXof = Org.BouncyCastle.Crypto.IXof;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/*
 * Implementation of the eXtendable Output Function (XOF) BLAKE2xs.
 * <p/>
 * BLAKE2xs offers a built-in keying mechanism to be used directly
 * for authentication ("Prefix-MAC") rather than a HMAC construction.
 * <p/>
 * BLAKE2xs offers a built-in support for a salt for randomized hashing
 * and a personal string for defining a unique hash function for each application.
 * <p/>
 * BLAKE2xs is optimized for 32-bit platforms and produces digests of any size
 * between 1 and 2^16-2 bytes. The length can also be unknown and then the maximum
 * length will be 2^32 blocks of 32 bytes.
 */
public partial class Blake2xsDigest : IXof {
	/*
	 * Magic number to indicate an unknown length of digest
	 */
	public const int UnknownDigestLength = 65535;

	private const int DIGEST_LENGTH = 32;

	private const long MAX_NUMBER_BLOCKS = 1L << 32;

	/*
	 * Expected digest length for the xof. It can be unknown.
	 */
	private int digestLength;

	/*
	 * Root hash that will take the updates
	 */
	private Blake2sDigest hash;

	/*
	 * Digest of the root hash
	 */
	private byte[] h0 = null;

	/*
	 * Digest of each round of the XOF
	 */
	private byte[] buf = new byte[32];

	/*
	 * Current position for a round
	 */
	private int bufPos = 32;

	/*
	 * Overall position of the digest. It is useful when the length is known
	 * in advance to get last block length.
	 */
	private int digestPos = 0;

	/*
	 * Keep track of the round number to detect the end of the digest after
	 * 2^32 blocks of 32 bytes.
	 */
	private long blockPos = 0;

	/*
	 * Current node offset incremented by 1 every round.
	 */
	private long nodeOffset;

	// digest purpose
	private readonly CryptoServicePurpose purpose;

	/*
	 * BLAKE2xs for hashing with unknown digest length
	 */
	public Blake2xsDigest() : this(UnknownDigestLength, CryptoServicePurpose.ANY) {
		//TODO: change this?
	}

	/*
	 * BLAKE2xs for hashing
	 *
	 * @param digestBytes The desired digest length in bytes. Must be above 1 and less than 2^16-1
	 */
	public Blake2xsDigest(int digestBytes, CryptoServicePurpose purpose) : this(digestBytes, null, null, null, purpose) {
	}

	public Blake2xsDigest(int digestBytes) : this(digestBytes, CryptoServicePurpose.ANY) {
		//TODO: change this?
	}

	/*
	 * BLAKE2xs with key
	 *
	 * @param digestBytes The desired digest length in bytes. Must be above 1 and less than 2^16-1
	 * @param key         A key up to 32 bytes or null
	 */
	public Blake2xsDigest(int digestBytes, byte[] key) : this(digestBytes, key, null, null, CryptoServicePurpose.ANY) {
		//TODO: change this?
	}

	/*
	 * BLAKE2xs with key, salt and personalization
	 *
	 * @param digestBytes     The desired digest length in bytes. Must be above 1 and less than 2^16-1
	 * @param key             A key up to 32 bytes or null
	 * @param salt            8 bytes or null
	 * @param personalization 8 bytes or null
	 */
	public Blake2xsDigest(int digestBytes, byte[] key, byte[] salt, byte[] personalization, CryptoServicePurpose purpose) {
		if (digestBytes < 1 || digestBytes > UnknownDigestLength) {
			throw new System.ArgumentException("BLAKE2xs digest length must be between 1 and 2^16-1");
		}
		digestLength = digestBytes;
		nodeOffset = ComputeNodeOffset();
		this.purpose = purpose;
		hash = new Blake2sDigest(DIGEST_LENGTH, key, salt, personalization, nodeOffset, purpose);
	}

	public Blake2xsDigest(Blake2xsDigest digest) {
		digestLength = digest.digestLength;
		hash = new Blake2sDigest(digest.hash);
		h0 = Arrays.Clone(digest.h0);
		buf = Arrays.Clone(digest.buf);
		bufPos = digest.bufPos;
		digestPos = digest.digestPos;
		blockPos = digest.blockPos;
		nodeOffset = digest.nodeOffset;
		purpose = digest.purpose;
	}

	/*
	 * Return the algorithm name.
	 *
	 * @return the algorithm name
	 */
	public virtual string AlgorithmName {
		get {
			return "BLAKE2xs";
		}
	}

	/*
	 * Return the size in bytes of the digest produced by this message digest.
	 *
	 * @return the size in bytes of the digest produced by this message digest.
	 */
	public virtual int GetDigestSize() {
		return digestLength;
	}

	/*
	 * Return the size in bytes of the internal buffer the digest applies its
	 * compression function to.
	 *
	 * @return byte length of the digest's internal buffer.
	 */
	public virtual int GetByteLength() {
		return hash.GetByteLength();
	}

	/*
	 * Return the maximum size in bytes the digest can produce when the length
	 * is unknown
	 *
	 * @return byte length of the largest digest with unknown length
	 */
	public virtual long GetUnknownMaxLength() {
		return MAX_NUMBER_BLOCKS * DIGEST_LENGTH;
	}

	/*
	 * Update the message digest with a single byte.
	 *
	 * @param in the input byte to be entered.
	 */
	public virtual void Update(byte @in) {
		hash.Update(@in);
	}

	/*
	 * Update the message digest with a block of bytes.
	 *
	 * @param in    the byte array containing the data.
	 * @param inOff the offset into the byte array where the data starts.
	 * @param len   the length of the data.
	 */
	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		hash.BlockUpdate(@in, inOff, len);
	}

	/*
	 * Reset the digest back to its initial state. The key, the salt and the
	 * personal string will remain for further computations.
	 */
	public virtual void Reset() {
		hash.Reset();
		h0 = null;
		bufPos = DIGEST_LENGTH;
		digestPos = 0;
		blockPos = 0;
		nodeOffset = ComputeNodeOffset();
	}

	/*
	 * Close the digest, producing the final digest value. The doFinal() call
	 * leaves the digest reset. Key, salt and personal string remain.
	 *
	 * @param out       the array the digest is to be copied into.
	 * @param outOffset the offset into the out array the digest is to start at.
	 */
	public virtual int DoFinal(byte[] @out, int outOffset) {
		return OutputFinal(@out, outOffset, digestLength);
	}

	/*
	 * Close the digest, producing the final digest value. The doFinal() call
	 * leaves the digest reset. Key, salt, personal string remain.
	 *
	 * @param out    output array to write the output bytes to.
	 * @param outOff offset to start writing the bytes at.
	 * @param outLen the number of output bytes requested.
	 */
	public virtual int OutputFinal(byte[] @out, int outOff, int outLen) {
		int ret = Output(@out, outOff, outLen);
		Reset();
		return ret;
	}

	/*
	 * Start outputting the results of the final calculation for this digest. Unlike doFinal, this method
	 * will continue producing output until the Xof is explicitly reset, or signals otherwise.
	 *
	 * @param out    output array to write the output bytes to.
	 * @param outOff offset to start writing the bytes at.
	 * @param outLen the number of output bytes requested.
	 * @return the number of bytes written
	 */
	public virtual int Output(byte[] @out, int outOff, int outLen) {
		if (outOff > (@out.Length - outLen)) {
			throw new OutputLengthException("output buffer too short");
		}
		if (h0 == null) {
			h0 = new byte[hash.GetDigestSize()];
			hash.DoFinal(h0, 0);
		}
		if (digestLength != UnknownDigestLength) {
			if (digestPos + outLen > digestLength) {
				throw new System.ArgumentException("Output length is above the digest length");
			}
		}
		else if (blockPos << 5 >= GetUnknownMaxLength()) {
			throw new System.ArgumentException("Maximum length is 2^32 blocks of 32 bytes");
		}
		for (int i = 0; i < outLen; i++) {
			if (bufPos >= DIGEST_LENGTH) {
				Blake2sDigest h = new Blake2sDigest(ComputeStepLength(), DIGEST_LENGTH, nodeOffset);
				h.BlockUpdate(h0, 0, h0.Length);
				Arrays.Fill(buf, unchecked((byte)(0)));
				h.DoFinal(buf, 0);
				bufPos = 0;
				nodeOffset++;
				blockPos++;
			}
			@out[outOff + i] = buf[bufPos];
			bufPos++;
			digestPos++;
		}
		return outLen;
	}

	// get the next round length. If the length is unknown, the digest length is
	// always the maximum.
	private int ComputeStepLength() {
		if (digestLength == UnknownDigestLength) {
			return DIGEST_LENGTH;
		}
		return JavaMath.Min(DIGEST_LENGTH, digestLength - digestPos);
	}

	private long ComputeNodeOffset() {
		return digestLength * 0x100000000L;
	}
}
