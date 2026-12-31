namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using Integers = Org.BouncyCastle.Utilities.Integers;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// Implementation of the cryptographic hash function BLAKE2s. BLAKE2s is optimized for 32-bit platforms and produces
/// digests of any size between 1 and 32 bytes.
/// </summary>
/// <remarks>
/// <para>
/// BLAKE2s offers a built-in keying mechanism to be used directly for authentication ("Prefix-MAC") rather than an HMAC
/// construction.
/// </para><para>
/// BLAKE2s offers built-in support for a salt for randomized hashing and a personal string for defining a unique hash
/// function for each application.</para>
/// </remarks>
public partial class Blake2sDigest : IExtendedDigest {
	/*
	 * BLAKE2s Initialization Vector (the same as SHA-256 IV).
	 *
	 * Produced from the square root of primes 2, 3, 5, 7, 11, 13, 17, 19.
	 */
	private static readonly int[] blake2s_IV = new int[] { 0x6a09e667, unchecked((int)0xbb67ae85), 0x3c6ef372, unchecked((int)0xa54ff53a), 0x510e527f, unchecked((int)0x9b05688c), 0x1f83d9ab, 0x5be0cd19 };

	/// <summary>Message word permutations</summary>
	private static readonly byte[][] blake2s_sigma = new byte[][] { new byte[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, new byte[] { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }, new byte[] { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 }, new byte[] { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 }, new byte[] { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 }, new byte[] { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 }, new byte[] { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 }, new byte[] { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 }, new byte[] { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 }, new byte[] { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 } };

	private const int ROUNDS = 10;

	// to use for Catenas H'
	private const int BLOCK_LENGTH_BYTES = 64;

	// bytes
	// General parameters:
	private int digestLength = 32;

	// 1 - 32 bytes
	private int keyLength = 0;

	// 0 - 32 bytes for keyed hashing for MAC
	private byte[] salt = null;

	private byte[] personalization = null;

	private byte[] key = null;

	// Tree hashing parameters:
	// The Tree Hashing Mode is not supported but these are used for
	// the XOF implementation
	private int fanout = 1;

	// 0 - 255
	private int depth = 1;

	// 1 - 255
	private int leafLength = 0;

	private long nodeOffset = 0L;

	private int nodeDepth = 0;

	private int innerHashLength = 0;

	private bool isLastNode = false;

	/// <summary>
	/// Whenever this buffer overflows, it will be processed in the compress()
	/// function. For performance issues, long messages will not use this buffer.
	/// </summary>
	private readonly byte[] buffer = new byte[BLOCK_LENGTH_BYTES];

	/// <summary>Position of last inserted byte</summary>
	private int bufferPos = 0;

	// a value from 0 up to BLOCK_LENGTH_BYTES
	/// <summary>Internal state, in the BLAKE2 paper it is called v</summary>
	private readonly int[] internalState = new int[16];

	/// <summary>State vector, in the BLAKE2 paper it is called h</summary>
	private readonly int[] chainValue = new int[8];

	// counter (counts bytes): Length up to 2^64 are supported
	/// <summary>holds least significant bits of counter</summary>
	private int t0 = 0;

	/// <summary>holds most significant bits of counter</summary>
	private int t1 = 0;

	/// <summary>finalization flag, for last block: ~0</summary>
	private int f0 = 0;

	// For Tree Hashing Mode, not used here:
	private int f1 = 0;

	// finalization flag, for last node: ~0L
	// digest purpose
	private readonly CryptoServicePurpose purpose;

	/// <summary>BLAKE2s-256 for hashing.</summary>
	public Blake2sDigest() : this(256, CryptoServicePurpose.Any) {
	}

	/// <summary>Basic sized constructor - size in bits.</summary>
	/// <param name="digestSize">size of digest (in bits)</param>
	public Blake2sDigest(int digestSize) : this(digestSize, CryptoServicePurpose.Any) {
	}

	public Blake2sDigest(Blake2sDigest digest) {
		JavaSystem.Arraycopy(digest.chainValue, 0, chainValue, 0, 8);
		JavaSystem.Arraycopy(digest.buffer, 0, buffer, 0, BLOCK_LENGTH_BYTES);
		this.bufferPos = digest.bufferPos;
		this.keyLength = digest.keyLength;
		this.key = Arrays.Clone(digest.key);
		this.digestLength = digest.digestLength;
		this.t0 = digest.t0;
		this.t1 = digest.t1;
		this.f0 = digest.f0;
		this.f1 = digest.f1;
		this.isLastNode = digest.isLastNode;
		this.salt = Arrays.Clone(digest.salt);
		this.personalization = Arrays.Clone(digest.personalization);
		this.fanout = digest.fanout;
		this.depth = digest.depth;
		this.leafLength = digest.leafLength;
		this.nodeOffset = digest.nodeOffset;
		this.nodeDepth = digest.nodeDepth;
		this.innerHashLength = digest.innerHashLength;
		this.purpose = digest.purpose;
	}

	/// <summary>BLAKE2s for hashing.</summary>
	/// <param name="digestBits">the desired digest length in bits. Must be a multiple of 8 and less than 256.</param>
	/// <param name="purpose">usage purpose.</param>
	public Blake2sDigest(int digestBits, CryptoServicePurpose purpose) {
		if (digestBits < 8 || digestBits > 256 || digestBits % 8 != 0) {
			throw new System.ArgumentException("BLAKE2s digest bit length must be a multiple of 8 and not greater than 256");
		}
		digestLength = digestBits / 8;
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, digestBits, purpose));
		Init(null, null, null);
	}

	/// <summary>BLAKE2s for authentication ("Prefix-MAC mode").</summary>
	/// <param name="key">a key up to 32 bytes or null</param>
	/// <remarks>
	/// After calling the doFinal() method, the key will remain to be used for
	/// further computations of this instance. The key can be overwritten using
	/// the clearKey() method.
	/// </remarks>
	public Blake2sDigest(byte[] key) : this(key, CryptoServicePurpose.Any) {
	}

	public Blake2sDigest(byte[] key, CryptoServicePurpose purpose) {
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, key.Length * 8, purpose));
		Init(null, null, key);
	}

	/// <summary>BLAKE2s with key, required digest length, salt and personalization.</summary>
	/// <param name="key">a key up to 32 bytes or null</param>
	/// <param name="digestBytes">from 1 up to 32 bytes</param>
	/// <param name="salt">8 bytes or null</param>
	/// <param name="personalization">8 bytes or null</param>
	/// <remarks>
	/// After calling the doFinal() method, the key, the salt and the personal
	/// string will remain and might be used for further computations with this
	/// instance. The key can be overwritten using the clearKey() method, the
	/// salt (pepper) can be overwritten using the clearSalt() method.
	/// </remarks>
	public Blake2sDigest(byte[] key, int digestBytes, byte[] salt, byte[] personalization) : this(key, digestBytes, salt, personalization, CryptoServicePurpose.Any) {
	}

	public Blake2sDigest(byte[] key, int digestBytes, byte[] salt, byte[] personalization, CryptoServicePurpose purpose) {
		if (digestBytes < 1 || digestBytes > 32) {
			throw new System.ArgumentException("Invalid digest length (required: 1 - 32)");
		}
		digestLength = digestBytes;
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, digestBytes * 8, purpose));
		Init(salt, personalization, key);
	}

	// XOF root hash parameters
	internal Blake2sDigest(int digestBytes, byte[] key, byte[] salt, byte[] personalization, long offset, CryptoServicePurpose purpose) {
		digestLength = digestBytes;
		nodeOffset = offset;
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, digestBytes * 8, purpose));
		Init(salt, personalization, key);
	}

	// XOF internal hash parameters
	internal Blake2sDigest(int digestBytes, int hashLength, long offset) : this(digestBytes, hashLength, offset, CryptoServicePurpose.Any) {
	}

	internal Blake2sDigest(int digestBytes, int hashLength, long offset, CryptoServicePurpose purpose) {
		digestLength = digestBytes;
		nodeOffset = offset;
		fanout = 0;
		depth = 0;
		leafLength = hashLength;
		innerHashLength = hashLength;
		nodeDepth = 0;
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, digestBytes * 8, purpose));
		Init(null, null, null);
	}

	internal Blake2sDigest(byte[] key, byte[] param) {
		this.purpose = CryptoServicePurpose.Any;
		digestLength = (sbyte)param[0];
		keyLength = (sbyte)param[1];
		fanout = param[2] & 0xFF;
		depth = param[3] & 0xFF;
		leafLength = Pack.LittleEndianToInt(param, 4);
		// bytes 8 to 13: node offset (for BLAKE2X, a 32 bit node offset and the XOF length)
		nodeOffset = (Pack.LittleEndianToInt(param, 8) & 0xFFFFFFFFL) | ((long)Pack.LittleEndianToShort(param, 12) & 0xFFFFL) << 32;
		nodeDepth = param[14] & 0xFF;
		innerHashLength = param[15] & 0xFF;
		byte[] salt = new byte[8];
		byte[] personalization = new byte[8];
		JavaSystem.Arraycopy(param, 16, salt, 0, 8);
		JavaSystem.Arraycopy(param, 24, personalization, 0, 8);
		Init(salt, personalization, key);
	}

	// initialize the digest's parameters
	private void Init(byte[] salt, byte[] personalization, byte[] key) {
		if (key != null && key.Length > 0) {
			keyLength = key.Length;
			if (keyLength > 32) {
				throw new System.ArgumentException("Keys > 32 bytes are not supported");
			}
			this.key = new byte[keyLength];
			JavaSystem.Arraycopy(key, 0, this.key, 0, keyLength);
			JavaSystem.Arraycopy(key, 0, buffer, 0, keyLength);
			bufferPos = BLOCK_LENGTH_BYTES;
			// zero padding
		}
		chainValue[0] = blake2s_IV[0] ^ (digestLength | (keyLength << 8) | ((fanout << 16) | (depth << 24)));
		chainValue[1] = blake2s_IV[1] ^ leafLength;
		int nofHi = (int)(nodeOffset >> 32);
		int nofLo = (int)nodeOffset;
		chainValue[2] = blake2s_IV[2] ^ nofLo;
		chainValue[3] = blake2s_IV[3] ^ (nofHi | (nodeDepth << 16) | (innerHashLength << 24));
		chainValue[4] = blake2s_IV[4];
		chainValue[5] = blake2s_IV[5];
		if (salt != null) {
			if (salt.Length != 8) {
				throw new System.ArgumentException("Salt length must be exactly 8 bytes");
			}
			this.salt = new byte[8];
			JavaSystem.Arraycopy(salt, 0, this.salt, 0, salt.Length);
			chainValue[4] ^= Pack.LittleEndianToInt(salt, 0);
			chainValue[5] ^= Pack.LittleEndianToInt(salt, 4);
		}
		chainValue[6] = blake2s_IV[6];
		chainValue[7] = blake2s_IV[7];
		if (personalization != null) {
			if (personalization.Length != 8) {
				throw new System.ArgumentException("Personalization length must be exactly 8 bytes");
			}
			this.personalization = new byte[8];
			JavaSystem.Arraycopy(personalization, 0, this.personalization, 0, personalization.Length);
			chainValue[6] ^= Pack.LittleEndianToInt(personalization, 0);
			chainValue[7] ^= Pack.LittleEndianToInt(personalization, 4);
		}
	}

	private void InitializeInternalState() {
		// initialize v:
		JavaSystem.Arraycopy(chainValue, 0, internalState, 0, chainValue.Length);
		JavaSystem.Arraycopy(blake2s_IV, 0, internalState, chainValue.Length, 4);
		internalState[12] = t0 ^ blake2s_IV[4];
		internalState[13] = t1 ^ blake2s_IV[5];
		internalState[14] = f0 ^ blake2s_IV[6];
		internalState[15] = f1 ^ blake2s_IV[7];
	}

	/// <summary>Update the message digest with a single byte.</summary>
	/// <param name="b">the input byte to be entered.</param>
	public virtual void Update(byte b) {
		// process the buffer if full else add to buffer:
		int remainingLength = BLOCK_LENGTH_BYTES - bufferPos;
		if (remainingLength == 0) {
			// full buffer
			IncrementCounter(BLOCK_LENGTH_BYTES);
			Compress(buffer, 0);
			Arrays.Fill(buffer, unchecked((byte)(0)));
			// clear buffer
			buffer[0] = b;
			bufferPos = 1;
		}
		else {
			buffer[bufferPos++] = b;
		}
	}

	/// <summary>Update the message digest with a block of bytes.</summary>
	/// <param name="message">the byte array containing the data.</param>
	/// <param name="offset">the offset into the byte array where the data starts.</param>
	/// <param name="len">the length of the data.</param>
	public virtual void BlockUpdate(byte[] message, int offset, int len) {
		if (message == null || len == 0) {
			return;
		}
		int remainingLength = 0;
		// left bytes of buffer
		if (bufferPos != 0) {
			// commenced, incomplete buffer
			// complete the buffer:
			remainingLength = BLOCK_LENGTH_BYTES - bufferPos;
			if (remainingLength >= len) {
				JavaSystem.Arraycopy(message, offset, buffer, bufferPos, len);
				bufferPos += len;
				return;
			}
			// full buffer + at least 1 byte
			JavaSystem.Arraycopy(message, offset, buffer, bufferPos, remainingLength);
			IncrementCounter(BLOCK_LENGTH_BYTES);
			Compress(buffer, 0);
			bufferPos = 0;
			Arrays.Fill(buffer, unchecked((byte)(0)));
			// clear buffer
		}
		// process blocks except last block (also if last block is full)
		int blockWiseLastPos = offset + len - BLOCK_LENGTH_BYTES;
		int messagePos = offset + remainingLength;
		while (messagePos < blockWiseLastPos) {
			// block wise 64 bytes without buffer:
			IncrementCounter(BLOCK_LENGTH_BYTES);
			Compress(message, messagePos);
			messagePos += BLOCK_LENGTH_BYTES;
		}
		// fill the buffer with left bytes, this might be a full block
		JavaSystem.Arraycopy(message, messagePos, buffer, 0, offset + len - messagePos);
		bufferPos += offset + len - messagePos;
	}

	/// <summary>
	/// Close the digest, producing the final digest value. The doFinal() call leaves the digest reset.
	/// Key, salt and personal string remain.
	/// </summary>
	/// <param name="out">the array the digest is to be copied into.</param>
	/// <param name="outOffset">the offset into the out array the digest is to start at.</param>
	public virtual int DoFinal(byte[] @out, int outOffset) {
		if (outOffset > (@out.Length - digestLength)) {
			throw new OutputLengthException("output buffer too short");
		}
		f0 = unchecked((int)0xFFFFFFFF);
		if (isLastNode) {
			f1 = unchecked((int)0xFFFFFFFF);
		}
		if (bufferPos > 0) {
			IncrementCounter(bufferPos);
		}
		Compress(buffer, 0);
		int full = digestLength >>> 2;
		int partial = digestLength & 3;
		Pack.IntToLittleEndian(chainValue, 0, full, @out, outOffset);
		if (partial > 0) {
			Pack.IntToLittleEndian_Low(chainValue[full], @out, outOffset + digestLength - partial, partial);
		}
		Reset();
		return digestLength;
	}

	/// <summary>
	/// Reset the digest back to its initial state. The key, the salt and the personal string will remain for further
	/// computations.
	/// </summary>
	public virtual void Reset() {
		bufferPos = 0;
		f0 = 0;
		f1 = 0;
		t0 = 0;
		t1 = 0;
		Arrays.Fill(internalState, 0);
		Arrays.Fill(buffer, unchecked((byte)(0)));
		if (key != null) {
			JavaSystem.Arraycopy(key, 0, buffer, 0, key.Length);
			bufferPos = BLOCK_LENGTH_BYTES;
			// zero padding
		}
		Init(this.salt, this.personalization, this.key);
	}

	private void Compress(byte[] message, int messagePos) {
		InitializeInternalState();
		int[] m = new int[16];
		Pack.LittleEndianToInt(message, messagePos, m);
		for (int round = 0; round < ROUNDS; round++) {
			// G apply to columns of internalState:m[blake2s_sigma[round][2 * blockPos]] /+1
			G(m[(sbyte)blake2s_sigma[round][0]], m[(sbyte)blake2s_sigma[round][1]], 0, 4, 8, 12);
			G(m[(sbyte)blake2s_sigma[round][2]], m[(sbyte)blake2s_sigma[round][3]], 1, 5, 9, 13);
			G(m[(sbyte)blake2s_sigma[round][4]], m[(sbyte)blake2s_sigma[round][5]], 2, 6, 10, 14);
			G(m[(sbyte)blake2s_sigma[round][6]], m[(sbyte)blake2s_sigma[round][7]], 3, 7, 11, 15);
			// G apply to diagonals of internalState:
			G(m[(sbyte)blake2s_sigma[round][8]], m[(sbyte)blake2s_sigma[round][9]], 0, 5, 10, 15);
			G(m[(sbyte)blake2s_sigma[round][10]], m[(sbyte)blake2s_sigma[round][11]], 1, 6, 11, 12);
			G(m[(sbyte)blake2s_sigma[round][12]], m[(sbyte)blake2s_sigma[round][13]], 2, 7, 8, 13);
			G(m[(sbyte)blake2s_sigma[round][14]], m[(sbyte)blake2s_sigma[round][15]], 3, 4, 9, 14);
		}
		// update chain values:
		for (int offset = 0; offset < chainValue.Length; offset++) {
			chainValue[offset] = chainValue[offset] ^ internalState[offset] ^ internalState[offset + 8];
		}
	}

	private void G(int m1, int m2, int posA, int posB, int posC, int posD) {
		internalState[posA] = internalState[posA] + internalState[posB] + m1;
		internalState[posD] = Integers.RotateRight(internalState[posD] ^ internalState[posA], 16);
		internalState[posC] = internalState[posC] + internalState[posD];
		internalState[posB] = Integers.RotateRight(internalState[posB] ^ internalState[posC], 12);
		internalState[posA] = internalState[posA] + internalState[posB] + m2;
		internalState[posD] = Integers.RotateRight(internalState[posD] ^ internalState[posA], 8);
		internalState[posC] = internalState[posC] + internalState[posD];
		internalState[posB] = Integers.RotateRight(internalState[posB] ^ internalState[posC], 7);
	}

	/// <summary>
	/// Mark this digest as computing the last node at its level of a hash tree. The setting is kept
	/// by reset() and by the copy constructor, like the other tree parameters.
	/// </summary>
	protected internal virtual void SetAsLastNode() {
		isLastNode = true;
	}

	/// <summary>Return the algorithm name.</summary>
	/// <returns>the algorithm name</returns>
	public virtual string AlgorithmName {
		get {
			return "BLAKE2s";
		}
	}

	/// <summary>Return the size in bytes of the digest produced by this message digest.</summary>
	/// <returns>the size in bytes of the digest produced by this message digest.</returns>
	public virtual int GetDigestSize() {
		return digestLength;
	}

	/// <summary>
	/// Return the size in bytes of the internal buffer the digest applies its compression function to.
	/// </summary>
	/// <value>byte length of the digest's internal buffer.</value>
	public virtual int ByteLength {
		get {
			return BLOCK_LENGTH_BYTES;
		}
	}

	/// <summary>Overwrite the key if it is no longer used (zeroization).</summary>
	public virtual void ClearKey() {
		if (key != null) {
			Arrays.Fill(key, unchecked((byte)(0)));
			Arrays.Fill(buffer, unchecked((byte)(0)));
		}
	}

	/// <summary>Overwrite the salt (pepper) if it is secret and no longer used (zeroization).</summary>
	public virtual void ClearSalt() {
		if (salt != null) {
			Arrays.Fill(salt, unchecked((byte)(0)));
		}
	}

	private void IncrementCounter(int count) {
		//        assert count > 0;
		t0 += count;
		if (Integers.CompareUnsigned(t0, count) < 0) {
			++t1;
		}
	}
}
