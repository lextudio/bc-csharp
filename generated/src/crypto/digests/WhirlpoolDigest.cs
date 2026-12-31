namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Implementation of WhirlpoolDigest, based on Java source published by Barreto and Rijmen.</summary>
public sealed partial class WhirlpoolDigest : IExtendedDigest, IMemoable {
	private const int BITCOUNT_ARRAY_SIZE = 32;

	private const int BYTE_LENGTH = 64;

	private const int DIGEST_LENGTH_BYTES = 512 / 8;

	private const int REDUCTION_POLYNOMIAL = 0x011d;

	// 2^8 + 2^4 + 2^3 + 2 + 1;
	private const int ROUNDS = 10;

	private static readonly int[] SBOX;

	private static readonly long[] C0;

	private static readonly long[] C1;

	private static readonly long[] C2;

	private static readonly long[] C3;

	private static readonly long[] C4;

	private static readonly long[] C5;

	private static readonly long[] C6;

	private static readonly long[] C7;

	/*
	 * increment() can be implemented in this way using 2 arrays or
	 * by having some temporary variables that are used to set the
	 * value provided by EIGHT[i] and carry within the loop.
	 *
	 * not having done any timing, this seems likely to be faster
	 * at the slight expense of 32*(sizeof short) bytes
	 */
	private static readonly short[] EIGHT;

	// int's are used to prevent sign extension.  The values that are really being used are actually just 0..255
	private static int MulX(int input) {
		return (input << 1) ^ (-(input >>> 7) & REDUCTION_POLYNOMIAL);
	}

	private static long PackIntoLong(int b7, int b6, int b5, int b4, int b3, int b2, int b1, int b0) {
		return ((long)b7 << 56) ^ ((long)b6 << 48) ^ ((long)b5 << 40) ^ ((long)b4 << 32) ^ ((long)b3 << 24) ^ ((long)b2 << 16) ^ ((long)b1 << 8) ^ b0;
	}

	private readonly long[] _rc = new long[ROUNDS + 1];

	private readonly CryptoServicePurpose purpose;

	public WhirlpoolDigest() : this(CryptoServicePurpose.Any) {
	}

	public WhirlpoolDigest(CryptoServicePurpose purpose) {
		_rc[0] = 0L;
		for (int r = 1; r <= ROUNDS; r++) {
			int i = 8 * (r - 1);
			_rc[r] = (C0[i] & unchecked((long)0xff00000000000000UL)) ^ (C1[i + 1] & 0x00ff000000000000L) ^ (C2[i + 2] & 0x0000ff0000000000L) ^ (C3[i + 3] & 0x000000ff00000000L) ^ (C4[i + 4] & 0x00000000ff000000L) ^ (C5[i + 5] & 0x0000000000ff0000L) ^ (C6[i + 6] & 0x000000000000ff00L) ^ (C7[i + 7] & 0x00000000000000ffL);
		}
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, GetDigestSize(), purpose));
	}

	// the current "cipher" state
	/// <summary>Copy constructor. This will copy the state of the provided message digest.</summary>
	public WhirlpoolDigest(WhirlpoolDigest originalDigest) {
		this.purpose = originalDigest.purpose;
		Reset(originalDigest);
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, GetDigestSize(), purpose));
	}

	// --------------------------------------------------------------------------------------//
	// -- buffer information --
	private byte[] _buffer = new byte[64];

	private int _bufferPos = 0;

	private short[] _bitCount = new short[BITCOUNT_ARRAY_SIZE];

	// -- internal hash state --
	private long[] _hash = new long[8];

	private long[] _K = new long[8];

	// the round key
	private long[] _L = new long[8];

	private long[] _block = new long[8];

	// mu (buffer)
	private long[] _state = new long[8];

	public string AlgorithmName {
		get {
			return "Whirlpool";
		}
	}

	public int GetDigestSize() {
		return DIGEST_LENGTH_BYTES;
	}

	public int DoFinal(byte[] @out, int outOff) {
		// sets out[outOff] .. out[outOff+DIGEST_LENGTH_BYTES]
		Finish();
		Pack.LongToBigEndian(_hash, @out, outOff);
		Reset();
		return GetDigestSize();
	}

	/// <summary>reset the chaining variables</summary>
	public void Reset() {
		// set variables to null, blank, whatever
		_bufferPos = 0;
		Arrays.Fill(_bitCount, unchecked((short)(0)));
		Arrays.Fill(_buffer, unchecked((byte)(0)));
		Arrays.Fill((ulong[])(object)(_hash), unchecked((ulong)(0)));
		Arrays.Fill((ulong[])(object)(_K), unchecked((ulong)(0)));
		Arrays.Fill((ulong[])(object)(_L), unchecked((ulong)(0)));
		Arrays.Fill((ulong[])(object)(_block), unchecked((ulong)(0)));
		Arrays.Fill((ulong[])(object)(_state), unchecked((ulong)(0)));
	}

	// this takes a buffer of information and fills the block
	private void ProcessFilledBuffer(byte[] @in, int inOff) {
		// copies into the block...
		Pack.BigEndianToLong(_buffer, 0, _block);
		ProcessBlock();
		_bufferPos = 0;
		Arrays.Fill(_buffer, unchecked((byte)(0)));
	}

	protected void ProcessBlock() {
		// buffer contents have been transferred to the _block[] array via processFilledBuffer
		// compute and apply K^0
		for (int i = 0; i < 8; i++) {
			_state[i] = _block[i] ^ (_K[i] = _hash[i]);
		}
		// iterate over the rounds
		for (int round = 1; round <= ROUNDS; round++) {
			for (int i = 0; i < 8; i++) {
				_L[i] = 0;
				_L[i] ^= C0[(int)(_K[(i - 0) & 7] >>> 56) & 0xff];
				_L[i] ^= C1[(int)(_K[(i - 1) & 7] >>> 48) & 0xff];
				_L[i] ^= C2[(int)(_K[(i - 2) & 7] >>> 40) & 0xff];
				_L[i] ^= C3[(int)(_K[(i - 3) & 7] >>> 32) & 0xff];
				_L[i] ^= C4[(int)(_K[(i - 4) & 7] >>> 24) & 0xff];
				_L[i] ^= C5[(int)(_K[(i - 5) & 7] >>> 16) & 0xff];
				_L[i] ^= C6[(int)(_K[(i - 6) & 7] >>> 8) & 0xff];
				_L[i] ^= C7[(int)_K[(i - 7) & 7] & 0xff];
			}
			JavaSystem.Arraycopy(_L, 0, _K, 0, _K.Length);
			_K[0] ^= _rc[round];
			// apply the round transformation
			for (int i = 0; i < 8; i++) {
				_L[i] = _K[i];
				_L[i] ^= C0[(int)(_state[(i - 0) & 7] >>> 56) & 0xff];
				_L[i] ^= C1[(int)(_state[(i - 1) & 7] >>> 48) & 0xff];
				_L[i] ^= C2[(int)(_state[(i - 2) & 7] >>> 40) & 0xff];
				_L[i] ^= C3[(int)(_state[(i - 3) & 7] >>> 32) & 0xff];
				_L[i] ^= C4[(int)(_state[(i - 4) & 7] >>> 24) & 0xff];
				_L[i] ^= C5[(int)(_state[(i - 5) & 7] >>> 16) & 0xff];
				_L[i] ^= C6[(int)(_state[(i - 6) & 7] >>> 8) & 0xff];
				_L[i] ^= C7[(int)_state[(i - 7) & 7] & 0xff];
			}
			// save the current state
			JavaSystem.Arraycopy(_L, 0, _state, 0, _state.Length);
		}
		// apply Miuaguchi-Preneel compression
		for (int i = 0; i < 8; i++) {
			_hash[i] ^= _state[i] ^ _block[i];
		}
	}

	public void Update(byte @in) {
		_buffer[_bufferPos] = @in;
		if (++_bufferPos == _buffer.Length) {
			ProcessFilledBuffer(_buffer, 0);
		}
		Increment();
	}

	private void Increment() {
		int carry = 0;
		for (int i = _bitCount.Length - 1; i >= 0; i--) {
			int sum = (_bitCount[i] & 0xff) + EIGHT[i] + carry;
			carry = sum >>> 8;
			_bitCount[i] = (short)(sum & 0xff);
		}
	}

	public void BlockUpdate(byte[] @in, int inOff, int len) {
		while (len > 0) {
			Update(@in[inOff]);
			++inOff;
			--len;
		}
	}

	private void Finish() {
		/*
		 * this makes a copy of the current bit length. at the expense of an
		 * object creation of 32 bytes rather than providing a _stopCounting
		 * boolean which was the alternative I could think of.
		 */
		byte[] bitLength = CopyBitLength();
		_buffer[_bufferPos] = unchecked((byte)(_buffer[_bufferPos] | (0x80)));
		if (++_bufferPos == _buffer.Length) {
			ProcessFilledBuffer(_buffer, 0);
		}
		/*
		 * Final block contains
		 * [ ... data .... ][0][0][0][ length ]
		 *
		 * if [ length ] cannot fit.  Need to create a new block.
		 */
		if (_bufferPos > 32) {
			while (_bufferPos != 0) {
				Update(unchecked((byte)(0)));
			}
		}
		while (_bufferPos <= 32) {
			Update(unchecked((byte)(0)));
		}
		// copy the length information to the final 32 bytes of the 64 byte block....
		JavaSystem.Arraycopy(bitLength, 0, _buffer, 32, bitLength.Length);
		ProcessFilledBuffer(_buffer, 0);
	}

	private byte[] CopyBitLength() {
		byte[] rv = new byte[BITCOUNT_ARRAY_SIZE];
		for (int i = 0; i < rv.Length; i++) {
			rv[i] = (byte)(_bitCount[i] & 0xff);
		}
		return rv;
	}

	public int ByteLength {
		get {
			return BYTE_LENGTH;
		}
	}

	public IMemoable Copy() {
		return new WhirlpoolDigest(this);
	}

	public void Reset(IMemoable other) {
		WhirlpoolDigest originalDigest = (WhirlpoolDigest)other;
		JavaSystem.Arraycopy(originalDigest._rc, 0, _rc, 0, _rc.Length);
		JavaSystem.Arraycopy(originalDigest._buffer, 0, _buffer, 0, _buffer.Length);
		this._bufferPos = originalDigest._bufferPos;
		JavaSystem.Arraycopy(originalDigest._bitCount, 0, _bitCount, 0, _bitCount.Length);
		// -- internal hash state --
		JavaSystem.Arraycopy(originalDigest._hash, 0, _hash, 0, _hash.Length);
		JavaSystem.Arraycopy(originalDigest._K, 0, _K, 0, _K.Length);
		JavaSystem.Arraycopy(originalDigest._L, 0, _L, 0, _L.Length);
		JavaSystem.Arraycopy(originalDigest._block, 0, _block, 0, _block.Length);
		JavaSystem.Arraycopy(originalDigest._state, 0, _state, 0, _state.Length);
	}

	static WhirlpoolDigest() {
		SBOX = new int[] { 0x18, 0x23, 0xc6, 0xe8, 0x87, 0xb8, 0x01, 0x4f, 0x36, 0xa6, 0xd2, 0xf5, 0x79, 0x6f, 0x91, 0x52, 0x60, 0xbc, 0x9b, 0x8e, 0xa3, 0x0c, 0x7b, 0x35, 0x1d, 0xe0, 0xd7, 0xc2, 0x2e, 0x4b, 0xfe, 0x57, 0x15, 0x77, 0x37, 0xe5, 0x9f, 0xf0, 0x4a, 0xda, 0x58, 0xc9, 0x29, 0x0a, 0xb1, 0xa0, 0x6b, 0x85, 0xbd, 0x5d, 0x10, 0xf4, 0xcb, 0x3e, 0x05, 0x67, 0xe4, 0x27, 0x41, 0x8b, 0xa7, 0x7d, 0x95, 0xd8, 0xfb, 0xee, 0x7c, 0x66, 0xdd, 0x17, 0x47, 0x9e, 0xca, 0x2d, 0xbf, 0x07, 0xad, 0x5a, 0x83, 0x33, 0x63, 0x02, 0xaa, 0x71, 0xc8, 0x19, 0x49, 0xd9, 0xf2, 0xe3, 0x5b, 0x88, 0x9a, 0x26, 0x32, 0xb0, 0xe9, 0x0f, 0xd5, 0x80, 0xbe, 0xcd, 0x34, 0x48, 0xff, 0x7a, 0x90, 0x5f, 0x20, 0x68, 0x1a, 0xae, 0xb4, 0x54, 0x93, 0x22, 0x64, 0xf1, 0x73, 0x12, 0x40, 0x08, 0xc3, 0xec, 0xdb, 0xa1, 0x8d, 0x3d, 0x97, 0x00, 0xcf, 0x2b, 0x76, 0x82, 0xd6, 0x1b, 0xb5, 0xaf, 0x6a, 0x50, 0x45, 0xf3, 0x30, 0xef, 0x3f, 0x55, 0xa2, 0xea, 0x65, 0xba, 0x2f, 0xc0, 0xde, 0x1c, 0xfd, 0x4d, 0x92, 0x75, 0x06, 0x8a, 0xb2, 0xe6, 0x0e, 0x1f, 0x62, 0xd4, 0xa8, 0x96, 0xf9, 0xc5, 0x25, 0x59, 0x84, 0x72, 0x39, 0x4c, 0x5e, 0x78, 0x38, 0x8c, 0xd1, 0xa5, 0xe2, 0x61, 0xb3, 0x21, 0x9c, 0x1e, 0x43, 0xc7, 0xfc, 0x04, 0x51, 0x99, 0x6d, 0x0d, 0xfa, 0xdf, 0x7e, 0x24, 0x3b, 0xab, 0xce, 0x11, 0x8f, 0x4e, 0xb7, 0xeb, 0x3c, 0x81, 0x94, 0xf7, 0xb9, 0x13, 0x2c, 0xd3, 0xe7, 0x6e, 0xc4, 0x03, 0x56, 0x44, 0x7f, 0xa9, 0x2a, 0xbb, 0xc1, 0x53, 0xdc, 0x0b, 0x9d, 0x6c, 0x31, 0x74, 0xf6, 0x46, 0xac, 0x89, 0x14, 0xe1, 0x16, 0x3a, 0x69, 0x09, 0x70, 0xb6, 0xd0, 0xed, 0xcc, 0x42, 0x98, 0xa4, 0x28, 0x5c, 0xf8, 0x86 };
		C0 = new long[256];
		C1 = new long[256];
		C2 = new long[256];
		C3 = new long[256];
		C4 = new long[256];
		C5 = new long[256];
		C6 = new long[256];
		C7 = new long[256];
		EIGHT = new short[BITCOUNT_ARRAY_SIZE];
		{
			EIGHT[BITCOUNT_ARRAY_SIZE - 1] = 8;
			for (int i = 0; i < 256; i++) {
				int v1 = SBOX[i];
				int v2 = MulX(v1);
				int v4 = MulX(v2);
				int v5 = v4 ^ v1;
				int v8 = MulX(v4);
				int v9 = v8 ^ v1;
				C0[i] = PackIntoLong(v1, v1, v4, v1, v8, v5, v2, v9);
				C1[i] = PackIntoLong(v9, v1, v1, v4, v1, v8, v5, v2);
				C2[i] = PackIntoLong(v2, v9, v1, v1, v4, v1, v8, v5);
				C3[i] = PackIntoLong(v5, v2, v9, v1, v1, v4, v1, v8);
				C4[i] = PackIntoLong(v8, v5, v2, v9, v1, v1, v4, v1);
				C5[i] = PackIntoLong(v1, v8, v5, v2, v9, v1, v1, v4);
				C6[i] = PackIntoLong(v4, v1, v8, v5, v2, v9, v1, v1);
				C7[i] = PackIntoLong(v1, v4, v1, v8, v5, v2, v9, v1);
			}
		}
	}
}
