namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using Longs = Org.BouncyCastle.Utilities.Longs;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// Implementation of the cryptographic hash function BLAKE2b. BLAKE2b is optimized for 64-bit platforms and produces
/// digests of any size between 1 and 64 bytes.
/// </summary>
/// <remarks>
/// <para>
/// BLAKE2b offers a built-in keying mechanism to be used directly for authentication ("Prefix-MAC") rather than an HMAC
/// construction.
/// </para><para>
/// BLAKE2b offers built-in support for a salt for randomized hashing and a personal string for defining a unique hash
/// function for each application.</para>
/// </remarks>
public partial class Blake2bDigest : IExtendedDigest {
	/*
	 * BLAKE2b Initialization Vector (the same as SHA-512 IV).
	 *
	 * Produced from the square root of primes 2, 3, 5, 7, 11, 13, 17, 19.
	 */
	private static readonly long[] blake2b_IV = new long[] { 0x6a09e667f3bcc908L, unchecked((long)0xbb67ae8584caa73bUL), 0x3c6ef372fe94f82bL, unchecked((long)0xa54ff53a5f1d36f1UL), 0x510e527fade682d1L, unchecked((long)0x9b05688c2b3e6c1fUL), 0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L };

	// Message word permutations:
	private static readonly byte[][] blake2b_sigma = new byte[][] { new byte[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, new byte[] { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }, new byte[] { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 }, new byte[] { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 }, new byte[] { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 }, new byte[] { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 }, new byte[] { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 }, new byte[] { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 }, new byte[] { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 }, new byte[] { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }, new byte[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, new byte[] { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 } };

	private const int ROUNDS = 12;

	// to use for Catenas H'
	private const int BLOCK_LENGTH_BYTES = 128;

	// bytes
	// General parameters:
	private int digestLength = 64;

	// 1 - 64 bytes
	private int keyLength = 0;

	// 0 - 64 bytes for keyed hashing for MAC
	private byte[] salt = null;

	private byte[] personalization = null;

	// the key
	private byte[] key = null;

	// Tree hashing parameters:
	// Because this class does not implement the Tree Hashing Mode,
	// these parameters can be treated as constants (see init() function)
	private int fanout = 1;

	// 0 - 255
	private int depth = 1;

	// 1 - 255
	private int leafLength = 0;

	private long nodeOffset = 0L;

	private int nodeDepth = 0;

	private int innerHashLength = 0;

	private bool isLastNode = false;

	// whenever this buffer overflows, it will be processed
	// in the compress() function.
	// For performance issues, long messages will not use this buffer.
	private readonly byte[] buffer = new byte[BLOCK_LENGTH_BYTES];

	// Position of last inserted byte:
	private int bufferPos = 0;

	// a value from 0 up to BLOCK_LENGTH_BYTES
	private readonly long[] internalState = new long[16];

	// In the BLAKE2 paper it is called: v
	private readonly long[] chainValue = new long[8];

	// state vector, in the BLAKE2 paper it is called: h
	private long t0 = 0L;

	// holds last significant bits, counter (counts bytes)
	private long t1 = 0L;

	// counter: Length up to 2^128 are supported
	private long f0 = 0L;

	// finalization flag, for last block: ~0L
	// For Tree Hashing Mode, not used here:
	private long f1 = 0L;

	// finalization flag, for last node: ~0L
	// digest purpose
	private readonly CryptoServicePurpose purpose;

	public Blake2bDigest() : this(512, CryptoServicePurpose.Any) {
	}

	/// <summary>Basic sized constructor - size in bits.</summary>
	/// <param name="digestSize">size of digest (in bits)</param>
	public Blake2bDigest(int digestSize) : this(digestSize, CryptoServicePurpose.Any) {
	}

	public Blake2bDigest(Blake2bDigest digest) {
		JavaSystem.Arraycopy(digest.chainValue, 0, chainValue, 0, 8);
		JavaSystem.Arraycopy(digest.buffer, 0, buffer, 0, BLOCK_LENGTH_BYTES);
		this.bufferPos = digest.bufferPos;
		this.keyLength = digest.keyLength;
		this.key = Arrays.Clone(digest.key);
		this.digestLength = digest.digestLength;
		this.personalization = Arrays.Clone(digest.personalization);
		this.salt = Arrays.Clone(digest.salt);
		this.t0 = digest.t0;
		this.t1 = digest.t1;
		this.f0 = digest.f0;
		this.f1 = digest.f1;
		this.fanout = digest.fanout;
		this.depth = digest.depth;
		this.leafLength = digest.leafLength;
		this.nodeOffset = digest.nodeOffset;
		this.nodeDepth = digest.nodeDepth;
		this.innerHashLength = digest.innerHashLength;
		this.isLastNode = digest.isLastNode;
		this.purpose = digest.purpose;
	}

	/// <summary>Basic sized constructor with purpose.</summary>
	/// <param name="digestSize">size of the digest in bits</param>
	/// <param name="purpose">usage purpose.</param>
	public Blake2bDigest(int digestSize, CryptoServicePurpose purpose) {
		this.purpose = purpose;
		if (digestSize < 8 || digestSize > 512 || digestSize % 8 != 0) {
			throw new System.ArgumentException("BLAKE2b digest bit length must be a multiple of 8 and not greater than 512");
		}
		keyLength = 0;
		this.digestLength = digestSize / 8;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, digestSize, purpose));
		Init();
	}

	/// <summary>
	/// BLAKE2b for authentication ("Prefix-MAC mode").
	/// After calling the doFinal() method, the key will
	/// remain to be used for further computations of
	/// this instance.
	/// The key can be overwritten using the clearKey() method.
	/// </summary>
	/// <param name="key">A key up to 64 bytes or null</param>
	public Blake2bDigest(byte[] key) : this(key, CryptoServicePurpose.Any) {
	}

	public Blake2bDigest(byte[] key, CryptoServicePurpose purpose) {
		// an empty key is no key (RFC 7693 sec. 3.3), not a block of zeros
		if (key != null && key.Length > 0) {
			if (key.Length > 64) {
				throw new System.ArgumentException("Keys > 64 bytes are not supported");
			}
			this.key = new byte[key.Length];
			JavaSystem.Arraycopy(key, 0, this.key, 0, key.Length);
			keyLength = key.Length;
			JavaSystem.Arraycopy(key, 0, buffer, 0, key.Length);
			bufferPos = BLOCK_LENGTH_BYTES;
			// zero padding
		}
		this.purpose = purpose;
		digestLength = 64;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, digestLength * 8, purpose));
		Init();
	}

	/// <summary>
	/// BLAKE2b with key, required digest length (in bytes), salt and personalization.
	/// After calling the doFinal() method, the key, the salt and the personal string
	/// will remain and might be used for further computations with this instance.
	/// The key can be overwritten using the clearKey() method, the salt (pepper)
	/// can be overwritten using the clearSalt() method.
	/// </summary>
	/// <param name="key">A key up to 64 bytes or null</param>
	/// <param name="digestLength">from 1 up to 64 bytes</param>
	/// <param name="salt">16 bytes or null</param>
	/// <param name="personalization">16 bytes or null</param>
	public Blake2bDigest(byte[] key, int digestLength, byte[] salt, byte[] personalization) : this(key, digestLength, salt, personalization, CryptoServicePurpose.Any) {
	}

	public Blake2bDigest(byte[] key, int digestLength, byte[] salt, byte[] personalization, CryptoServicePurpose purpose) {
		this.purpose = purpose;
		if (digestLength < 1 || digestLength > 64) {
			throw new System.ArgumentException("Invalid digest length (required: 1 - 64)");
		}
		this.digestLength = digestLength;
		if (salt != null) {
			if (salt.Length != 16) {
				throw new System.ArgumentException("salt length must be exactly 16 bytes");
			}
			this.salt = new byte[16];
			JavaSystem.Arraycopy(salt, 0, this.salt, 0, salt.Length);
		}
		if (personalization != null) {
			if (personalization.Length != 16) {
				throw new System.ArgumentException("personalization length must be exactly 16 bytes");
			}
			this.personalization = new byte[16];
			JavaSystem.Arraycopy(personalization, 0, this.personalization, 0, personalization.Length);
		}
		// an empty key is no key (RFC 7693 sec. 3.3), not a block of zeros
		if (key != null && key.Length > 0) {
			if (key.Length > 64) {
				throw new System.ArgumentException("Keys > 64 bytes are not supported");
			}
			this.key = new byte[key.Length];
			JavaSystem.Arraycopy(key, 0, this.key, 0, key.Length);
			keyLength = key.Length;
			JavaSystem.Arraycopy(key, 0, buffer, 0, key.Length);
			bufferPos = BLOCK_LENGTH_BYTES;
			// zero padding
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, digestLength * 8, purpose));
		Init();
	}

	/// <summary>
	/// BLAKE2b with an explicit parameter block, laid out as in RFC 7693 sec. 2.5: digest length, key length, fanout,
	/// depth, leaf length, node offset, node depth, inner hash length, salt and personalization.
	/// </summary>
	/// <param name="key">
	/// the key, exactly as long as the key length in the parameter block, or null if the caller
	///              absorbs the key itself (as a tree hash such as BLAKE2bp does).
	/// </param>
	/// <param name="param">the 64 byte parameter block.</param>
	public Blake2bDigest(byte[] key, byte[] param) {
		this.purpose = CryptoServicePurpose.Any;
		if (param.Length != 64) {
			throw new System.ArgumentException("BLAKE2b parameter block must be 64 bytes");
		}
		digestLength = param[0] & 0xFF;
		if (digestLength < 1 || digestLength > 64) {
			throw new System.ArgumentException("Invalid digest length (required: 1 - 64)");
		}
		keyLength = param[1] & 0xFF;
		if (keyLength > 64) {
			throw new System.ArgumentException("Keys > 64 bytes are not supported");
		}
		fanout = param[2] & 0xFF;
		depth = param[3] & 0xFF;
		leafLength = Pack.LittleEndianToInt(param, 4);
		nodeOffset = Pack.LittleEndianToLong(param, 8);
		nodeDepth = param[16] & 0xFF;
		innerHashLength = param[17] & 0xFF;
		salt = Arrays.CopyOfRange(param, 32, 48);
		personalization = Arrays.CopyOfRange(param, 48, 64);
		if (key != null) {
			if (key.Length != keyLength) {
				throw new System.ArgumentException("key length does not match parameter block");
			}
			if (keyLength > 0) {
				this.key = Arrays.Clone(key);
				JavaSystem.Arraycopy(key, 0, buffer, 0, key.Length);
				bufferPos = BLOCK_LENGTH_BYTES;
				// zero padding
			}
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, digestLength * 8, purpose));
		Init();
	}

	// initialize chainValue
	private void Init() {
		chainValue[0] = blake2b_IV[0] ^ (digestLength | (keyLength << 8) | (fanout << 16) | ((long)depth << 24) | ((leafLength & 0xFFFFFFFFL) << 32));
		chainValue[1] = blake2b_IV[1] ^ nodeOffset;
		chainValue[2] = blake2b_IV[2] ^ (nodeDepth | (innerHashLength << 8));
		chainValue[3] = blake2b_IV[3];
		chainValue[4] = blake2b_IV[4];
		chainValue[5] = blake2b_IV[5];
		if (salt != null) {
			chainValue[4] ^= Pack.LittleEndianToLong(salt, 0);
			chainValue[5] ^= Pack.LittleEndianToLong(salt, 8);
		}
		chainValue[6] = blake2b_IV[6];
		chainValue[7] = blake2b_IV[7];
		if (personalization != null) {
			chainValue[6] ^= Pack.LittleEndianToLong(personalization, 0);
			chainValue[7] ^= Pack.LittleEndianToLong(personalization, 8);
		}
	}

	private void InitializeInternalState() {
		// initialize v:
		JavaSystem.Arraycopy(chainValue, 0, internalState, 0, chainValue.Length);
		JavaSystem.Arraycopy(blake2b_IV, 0, internalState, chainValue.Length, 4);
		internalState[12] = t0 ^ blake2b_IV[4];
		internalState[13] = t1 ^ blake2b_IV[5];
		internalState[14] = f0 ^ blake2b_IV[6];
		internalState[15] = f1 ^ blake2b_IV[7];
	}

	/// <summary>update the message digest with a single byte.</summary>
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

	/// <summary>update the message digest with a block of bytes.</summary>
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
			// block wise 128 bytes without buffer:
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
		f0 = unchecked((long)0xFFFFFFFFFFFFFFFFUL);
		if (isLastNode) {
			f1 = unchecked((long)0xFFFFFFFFFFFFFFFFUL);
		}
		if (bufferPos > 0) {
			IncrementCounter(bufferPos);
		}
		Compress(buffer, 0);
		int full = digestLength >>> 3;
		int partial = digestLength & 7;
		Pack.LongToLittleEndian(chainValue, 0, full, @out, outOffset);
		if (partial > 0) {
			Pack.LongToLittleEndian_Low(chainValue[full], @out, outOffset + digestLength - partial, partial);
		}
		Reset();
		return digestLength;
	}

	/// <summary>
	/// Reset the digest back to it's initial state. The key, the salt and the personal string will remain for further
	/// computations.
	/// </summary>
	public virtual void Reset() {
		bufferPos = 0;
		f0 = 0L;
		f1 = 0L;
		t0 = 0L;
		t1 = 0L;
		Arrays.Fill((ulong[])(object)(internalState), unchecked((ulong)(0L)));
		Arrays.Fill(buffer, unchecked((byte)(0)));
		if (key != null) {
			JavaSystem.Arraycopy(key, 0, buffer, 0, key.Length);
			bufferPos = BLOCK_LENGTH_BYTES;
			// zero padding
		}
		Init();
	}

	private void Compress(byte[] message, int messagePos) {
		InitializeInternalState();
		long[] m = new long[16];
		Pack.LittleEndianToLong(message, messagePos, m);
		for (int round = 0; round < ROUNDS; round++) {
			// G apply to columns of internalState:m[blake2b_sigma[round][2 * blockPos]] /+1
			G(m[(sbyte)blake2b_sigma[round][0]], m[(sbyte)blake2b_sigma[round][1]], 0, 4, 8, 12);
			G(m[(sbyte)blake2b_sigma[round][2]], m[(sbyte)blake2b_sigma[round][3]], 1, 5, 9, 13);
			G(m[(sbyte)blake2b_sigma[round][4]], m[(sbyte)blake2b_sigma[round][5]], 2, 6, 10, 14);
			G(m[(sbyte)blake2b_sigma[round][6]], m[(sbyte)blake2b_sigma[round][7]], 3, 7, 11, 15);
			// G apply to diagonals of internalState:
			G(m[(sbyte)blake2b_sigma[round][8]], m[(sbyte)blake2b_sigma[round][9]], 0, 5, 10, 15);
			G(m[(sbyte)blake2b_sigma[round][10]], m[(sbyte)blake2b_sigma[round][11]], 1, 6, 11, 12);
			G(m[(sbyte)blake2b_sigma[round][12]], m[(sbyte)blake2b_sigma[round][13]], 2, 7, 8, 13);
			G(m[(sbyte)blake2b_sigma[round][14]], m[(sbyte)blake2b_sigma[round][15]], 3, 4, 9, 14);
		}
		// update chain values:
		for (int offset = 0; offset < chainValue.Length; offset++) {
			chainValue[offset] = chainValue[offset] ^ internalState[offset] ^ internalState[offset + 8];
		}
	}

	private void G(long m1, long m2, int posA, int posB, int posC, int posD) {
		internalState[posA] = internalState[posA] + internalState[posB] + m1;
		internalState[posD] = Longs.RotateRight(internalState[posD] ^ internalState[posA], 32);
		internalState[posC] = internalState[posC] + internalState[posD];
		internalState[posB] = Longs.RotateRight(internalState[posB] ^ internalState[posC], 24);
		// replaces 25 of BLAKE
		internalState[posA] = internalState[posA] + internalState[posB] + m2;
		internalState[posD] = Longs.RotateRight(internalState[posD] ^ internalState[posA], 16);
		internalState[posC] = internalState[posC] + internalState[posD];
		internalState[posB] = Longs.RotateRight(internalState[posB] ^ internalState[posC], 63);
		// replaces 11 of BLAKE
	}

	/// <summary>
	/// Mark this digest as computing the last node at its level of a hash tree. The setting is kept
	/// by reset() and by the copy constructor, like the other tree parameters.
	/// </summary>
	protected internal virtual void SetAsLastNode() {
		isLastNode = true;
	}

	/// <summary>return the algorithm name</summary>
	/// <returns>the algorithm name</returns>
	public virtual string AlgorithmName {
		get {
			return "BLAKE2b";
		}
	}

	/// <summary>return the size, in bytes, of the digest produced by this message digest.</summary>
	/// <returns>the size, in bytes, of the digest produced by this message digest.</returns>
	public virtual int GetDigestSize() {
		return digestLength;
	}

	/// <summary>
	/// Return the size in bytes of the internal buffer the digest applies it's compression function to.
	/// </summary>
	/// <value>byte length of the digests internal buffer.</value>
	public virtual int ByteLength {
		get {
			return BLOCK_LENGTH_BYTES;
		}
	}

	/// <summary>Overwrite the key if it is no longer used (zeroization)</summary>
	public virtual void ClearKey() {
		if (key != null) {
			Arrays.Fill(key, unchecked((byte)(0)));
			Arrays.Fill(buffer, unchecked((byte)(0)));
		}
	}

	/// <summary>Overwrite the salt (pepper) if it is secret and no longer used (zeroization)</summary>
	public virtual void ClearSalt() {
		if (salt != null) {
			Arrays.Fill(salt, unchecked((byte)(0)));
		}
	}

	private void IncrementCounter(int count) {
		//        assert count > 0;
		long count64 = (long)count;
		t0 += count64;
		if (Longs.CompareUnsigned(t0, count64) < 0) {
			++t1;
		}
	}
}
