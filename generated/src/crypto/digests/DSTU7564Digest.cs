namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// Reference implementation of national ukrainian standard of hashing transformation DSTU7564.
/// Thanks to Roman Oliynykov' native C implementation:
/// https://github.com/Roman-Oliynykov/Kupyna-reference
/// </summary>
public partial class Dstu7564Digest : IExtendedDigest, IMemoable {
	/* Number of 8-byte words in operating state for <= 256-bit hash codes */
	private const int NB_512 = 8;

	/* Number of 8-byte words in operating state for <= 512-bit hash codes */
	private const int NB_1024 = 16;

	/* Number of rounds for 512-bit state */
	private const int NR_512 = 10;

	/* Number of rounds for 1024-bit state */
	private const int NR_1024 = 14;

	private readonly CryptoServicePurpose purpose;

	private int hashSize;

	private int blockSize;

	private int columns;

	private int rounds;

	private long[] state;

	private long[] tempState1;

	private long[] tempState2;

	private long[] tempBuf;

	// TODO Guard against 'inputBlocks' overflow (2^64 blocks)
	private long inputBlocks;

	private int bufOff;

	private byte[] buf;

	public Dstu7564Digest(Dstu7564Digest digest) {
		this.purpose = digest.purpose;
		CopyIn(digest);
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
	}

	public Dstu7564Digest(int hashSizeBits) : this(hashSizeBits, CryptoServicePurpose.Any) {
	}

	public Dstu7564Digest(int hashSizeBits, CryptoServicePurpose purpose) {
		this.purpose = purpose;
		if (hashSizeBits == 256 || hashSizeBits == 384 || hashSizeBits == 512) {
			this.hashSize = hashSizeBits >>> 3;
		}
		else {
			throw new System.ArgumentException("Hash size is not recommended. Use 256/384/512 instead");
		}
		if (hashSizeBits > 256) {
			this.columns = NB_1024;
			this.rounds = NR_1024;
		}
		else {
			this.columns = NB_512;
			this.rounds = NR_512;
		}
		this.blockSize = columns << 3;
		this.state = new long[columns];
		this.state[0] = blockSize;
		this.tempState1 = new long[columns];
		this.tempState2 = new long[columns];
		this.tempBuf = new long[columns];
		this.buf = new byte[blockSize];
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
	}

	private void CopyIn(Dstu7564Digest digest) {
		this.hashSize = digest.hashSize;
		this.blockSize = digest.blockSize;
		this.rounds = digest.rounds;
		if (columns > 0 && columns == digest.columns) {
			JavaSystem.Arraycopy(digest.state, 0, state, 0, columns);
			JavaSystem.Arraycopy(digest.buf, 0, buf, 0, blockSize);
		}
		else {
			this.columns = digest.columns;
			this.state = Arrays.Clone(digest.state);
			this.tempState1 = new long[columns];
			this.tempState2 = new long[columns];
			this.tempBuf = new long[columns];
			this.buf = Arrays.Clone(digest.buf);
		}
		this.inputBlocks = digest.inputBlocks;
		this.bufOff = digest.bufOff;
	}

	public virtual string AlgorithmName {
		get {
			return "DSTU7564";
		}
	}

	public virtual int GetDigestSize() {
		return hashSize;
	}

	public virtual int ByteLength {
		get {
			return blockSize;
		}
	}

	public virtual void Update(byte @in) {
		buf[bufOff++] = @in;
		if (bufOff == blockSize) {
			ProcessBlock(buf, 0);
			bufOff = 0;
			++inputBlocks;
		}
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		while (bufOff != 0 && len > 0) {
			Update(@in[inOff++]);
			--len;
		}
		if (len > 0) {
			while (len >= blockSize) {
				ProcessBlock(@in, inOff);
				inOff += blockSize;
				len -= blockSize;
				++inputBlocks;
			}
			while (len > 0) {
				Update(@in[inOff++]);
				--len;
			}
		}
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		// Apply padding: terminator byte and 96-bit length field
		{
			int inputBytes = bufOff;
			buf[bufOff++] = unchecked((byte)(0x80));
			int lenPos = blockSize - 12;
			if (bufOff > lenPos) {
				while (bufOff < blockSize) {
					buf[bufOff++] = 0;
				}
				bufOff = 0;
				ProcessBlock(buf, 0);
			}
			while (bufOff < lenPos) {
				buf[bufOff++] = 0;
			}
			long c = ((inputBlocks & 0xFFFFFFFFL) * blockSize + inputBytes) << 3;
			Pack.IntToLittleEndian((int)c, buf, bufOff);
			bufOff += 4;
			c >>>= 32;
			c += ((inputBlocks >>> 32) * blockSize) << 3;
			Pack.LongToLittleEndian(c, buf, bufOff);
			//            bufOff += 8;
			ProcessBlock(buf, 0);
		}
		{
			JavaSystem.Arraycopy(state, 0, tempState1, 0, columns);
			P(tempState1);
			for (int col = 0; col < columns; ++col) {
				state[col] ^= tempState1[col];
			}
		}
		int neededColumns = hashSize >>> 3;
		for (int col = columns - neededColumns; col < columns; ++col) {
			Pack.LongToLittleEndian(state[col], @out, outOff);
			outOff += 8;
		}
		Reset();
		return hashSize;
	}

	public virtual void Reset() {
		Arrays.Fill((ulong[])(object)(state), unchecked((ulong)(0L)));
		state[0] = blockSize;
		inputBlocks = 0;
		bufOff = 0;
	}

	private void ProcessBlock(byte[] input, int inOff) {
		int pos = inOff;
		for (int col = 0; col < columns; ++col) {
			long word = Pack.LittleEndianToLong(input, pos);
			pos += 8;
			tempState1[col] = state[col] ^ word;
			tempState2[col] = word;
		}
		P(tempState1);
		Q(tempState2);
		for (int col = 0; col < columns; ++col) {
			state[col] ^= tempState1[col] ^ tempState2[col];
		}
	}

	private void P(long[] s) {
		for (int round = 0; round < rounds; ++round) {
			long rc = round;
			/* AddRoundConstants */
			for (int col = 0; col < columns; ++col) {
				s[col] ^= rc;
				rc += 0x10L;
			}
			/* shiftRows + subBytes + mixColumns, fused into T-table lookups */
			Transform(s);
		}
	}

	private void Q(long[] s) {
		for (int round = 0; round < rounds; ++round) {
			/* AddRoundConstantsQ */
			long rc = ((long)(((columns - 1) << 4) ^ round) << 56) | 0x00F0F0F0F0F0F0F3L;
			for (int col = 0; col < columns; ++col) {
				s[col] += rc;
				rc -= 0x1000000000000000L;
			}
			/* shiftRows + subBytes + mixColumns, fused into T-table lookups */
			Transform(s);
		}
	}

	/*
	 * Fused shiftRows + subBytes + mixColumns. Each output column is the XOR of eight
	 * precomputed T-table entries (Whirlpool C0..C7 form): T_k folds the row-k S-box and the
	 * mixColumn contribution of byte position k, while shiftRows is folded into the source-column
	 * selection. Row r of an output column is drawn from input column (col - shift[r]) mod columns,
	 * with shift = {0,1,2,3,4,5,6,7} for the 512-bit state and {0,1,2,3,4,5,6,11} for the 1024-bit
	 * state (only row 7 differs). columns is a power of two, so the modulo is a mask.
	 */
	private void Transform(long[] s) {
		long[] t = tempBuf;
		JavaSystem.Arraycopy(s, 0, t, 0, columns);
		int mask = columns - 1;
		int s7 = columns == NB_512 ? 7 : 11;
		for (int col = 0; col < columns; ++col) {
			s[col] = T0[(int)t[col] & 0xFF] ^ T1[(int)(t[(col - 1) & mask] >>> 8) & 0xFF] ^ T2[(int)(t[(col - 2) & mask] >>> 16) & 0xFF] ^ T3[(int)(t[(col - 3) & mask] >>> 24) & 0xFF] ^ T4[(int)(t[(col - 4) & mask] >>> 32) & 0xFF] ^ T5[(int)(t[(col - 5) & mask] >>> 40) & 0xFF] ^ T6[(int)(t[(col - 6) & mask] >>> 48) & 0xFF] ^ T7[(int)(t[(col - s7) & mask] >>> 56) & 0xFF];
		}
	}

	private static long MixColumn(long c) {
		//        // Calculate column multiplied by powers of 'x'
		//        long x0 = c;
		//        long x1 = ((x0 & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((x0 & 0x8080808080808080L) >>> 7) * 0x1DL);
		//        long x2 = ((x1 & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((x1 & 0x8080808080808080L) >>> 7) * 0x1DL);
		//        long x3 = ((x2 & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((x2 & 0x8080808080808080L) >>> 7) * 0x1DL);
		//
		//        // Calculate products with circulant matrix from (0x01, 0x01, 0x05, 0x01, 0x08, 0x06, 0x07, 0x04)
		//        long m0 = x0;
		//        long m1 = x0;
		//        long m2 = x0 ^ x2;
		//        long m3 = x0;
		//        long m4 = x3;
		//        long m5 = x1 ^ x2;
		//        long m6 = x0 ^ x1 ^ x2;
		//        long m7 = x2;
		//
		//        // Assemble the rotated products
		//        return m0
		//            ^ rotate(8, m1)
		//            ^ rotate(16, m2)
		//            ^ rotate(24, m3)
		//            ^ rotate(32, m4)
		//            ^ rotate(40, m5)
		//            ^ rotate(48, m6)
		//            ^ rotate(56, m7);
		// Multiply elements by 'x'
		long x1 = ((c & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((c & unchecked((long)0x8080808080808080UL)) >>> 7) * 0x1DL);
		long u;
		long v;
		u = Rotate(8, c) ^ c;
		u ^= Rotate(16, u);
		u ^= Rotate(48, c);
		v = u ^ c ^ x1;
		// Multiply elements by 'x^2'
		v = ((v & 0x3F3F3F3F3F3F3F3FL) << 2) ^ (((v & unchecked((long)0x8080808080808080UL)) >>> 6) * 0x1DL) ^ (((v & 0x4040404040404040L) >>> 6) * 0x1DL);
		return u ^ Rotate(32, v) ^ Rotate(40, x1) ^ Rotate(48, x1);
	}

	private static long Rotate(int n, long x) {
		return (x >>> n) | (x << -n);
	}

	private static readonly byte[] S0;

	private static readonly byte[] S1;

	private static readonly byte[] S2;

	private static readonly byte[] S3;

	/*
	 * T-tables fusing subBytes and mixColumns (Whirlpool C0..C7 form). T_k[b] places the row-k
	 * S-box image of b at byte position k and applies the MDS mixColumn, so that the combined
	 * subBytes + mixColumns of a column equals the XOR of the eight T_k[byte_k] lookups; shiftRows
	 * is folded into the source-column selection in transform(). Rows 0/4 use S0, 1/5 S1, 2/6 S2,
	 * 3/7 S3 (matching the original subBytes byte-position mapping).
	 */
	private static readonly long[] T0;

	private static readonly long[] T1;

	private static readonly long[] T2;

	private static readonly long[] T3;

	private static readonly long[] T4;

	private static readonly long[] T5;

	private static readonly long[] T6;

	private static readonly long[] T7;

	public virtual IMemoable Copy() {
		return new Dstu7564Digest(this);
	}

	public virtual void Reset(IMemoable other) {
		Dstu7564Digest d = (Dstu7564Digest)other;
		CopyIn(d);
	}

	protected virtual ICryptoServiceProperties CryptoServiceProperties() {
		return Utils.GetDefaultProperties(this, 256, purpose);
	}

	static Dstu7564Digest() {
		S0 = new byte[] { unchecked((byte)(0xa8)), unchecked((byte)(0x43)), unchecked((byte)(0x5f)), unchecked((byte)(0x06)), unchecked((byte)(0x6b)), unchecked((byte)(0x75)), unchecked((byte)(0x6c)), unchecked((byte)(0x59)), unchecked((byte)(0x71)), unchecked((byte)(0xdf)), unchecked((byte)(0x87)), unchecked((byte)(0x95)), unchecked((byte)(0x17)), unchecked((byte)(0xf0)), unchecked((byte)(0xd8)), unchecked((byte)(0x09)), unchecked((byte)(0x6d)), unchecked((byte)(0xf3)), unchecked((byte)(0x1d)), unchecked((byte)(0xcb)), unchecked((byte)(0xc9)), unchecked((byte)(0x4d)), unchecked((byte)(0x2c)), unchecked((byte)(0xaf)), unchecked((byte)(0x79)), unchecked((byte)(0xe0)), unchecked((byte)(0x97)), unchecked((byte)(0xfd)), unchecked((byte)(0x6f)), unchecked((byte)(0x4b)), unchecked((byte)(0x45)), unchecked((byte)(0x39)), unchecked((byte)(0x3e)), unchecked((byte)(0xdd)), unchecked((byte)(0xa3)), unchecked((byte)(0x4f)), unchecked((byte)(0xb4)), unchecked((byte)(0xb6)), unchecked((byte)(0x9a)), unchecked((byte)(0x0e)), unchecked((byte)(0x1f)), unchecked((byte)(0xbf)), unchecked((byte)(0x15)), unchecked((byte)(0xe1)), unchecked((byte)(0x49)), unchecked((byte)(0xd2)), unchecked((byte)(0x93)), unchecked((byte)(0xc6)), unchecked((byte)(0x92)), unchecked((byte)(0x72)), unchecked((byte)(0x9e)), unchecked((byte)(0x61)), unchecked((byte)(0xd1)), unchecked((byte)(0x63)), unchecked((byte)(0xfa)), unchecked((byte)(0xee)), unchecked((byte)(0xf4)), unchecked((byte)(0x19)), unchecked((byte)(0xd5)), unchecked((byte)(0xad)), unchecked((byte)(0x58)), unchecked((byte)(0xa4)), unchecked((byte)(0xbb)), unchecked((byte)(0xa1)), unchecked((byte)(0xdc)), unchecked((byte)(0xf2)), unchecked((byte)(0x83)), unchecked((byte)(0x37)), unchecked((byte)(0x42)), unchecked((byte)(0xe4)), unchecked((byte)(0x7a)), unchecked((byte)(0x32)), unchecked((byte)(0x9c)), unchecked((byte)(0xcc)), unchecked((byte)(0xab)), unchecked((byte)(0x4a)), unchecked((byte)(0x8f)), unchecked((byte)(0x6e)), unchecked((byte)(0x04)), unchecked((byte)(0x27)), unchecked((byte)(0x2e)), unchecked((byte)(0xe7)), unchecked((byte)(0xe2)), unchecked((byte)(0x5a)), unchecked((byte)(0x96)), unchecked((byte)(0x16)), unchecked((byte)(0x23)), unchecked((byte)(0x2b)), unchecked((byte)(0xc2)), unchecked((byte)(0x65)), unchecked((byte)(0x66)), unchecked((byte)(0x0f)), unchecked((byte)(0xbc)), unchecked((byte)(0xa9)), unchecked((byte)(0x47)), unchecked((byte)(0x41)), unchecked((byte)(0x34)), unchecked((byte)(0x48)), unchecked((byte)(0xfc)), unchecked((byte)(0xb7)), unchecked((byte)(0x6a)), unchecked((byte)(0x88)), unchecked((byte)(0xa5)), unchecked((byte)(0x53)), unchecked((byte)(0x86)), unchecked((byte)(0xf9)), unchecked((byte)(0x5b)), unchecked((byte)(0xdb)), unchecked((byte)(0x38)), unchecked((byte)(0x7b)), unchecked((byte)(0xc3)), unchecked((byte)(0x1e)), unchecked((byte)(0x22)), unchecked((byte)(0x33)), unchecked((byte)(0x24)), unchecked((byte)(0x28)), unchecked((byte)(0x36)), unchecked((byte)(0xc7)), unchecked((byte)(0xb2)), unchecked((byte)(0x3b)), unchecked((byte)(0x8e)), unchecked((byte)(0x77)), unchecked((byte)(0xba)), unchecked((byte)(0xf5)), unchecked((byte)(0x14)), unchecked((byte)(0x9f)), unchecked((byte)(0x08)), unchecked((byte)(0x55)), unchecked((byte)(0x9b)), unchecked((byte)(0x4c)), unchecked((byte)(0xfe)), unchecked((byte)(0x60)), unchecked((byte)(0x5c)), unchecked((byte)(0xda)), unchecked((byte)(0x18)), unchecked((byte)(0x46)), unchecked((byte)(0xcd)), unchecked((byte)(0x7d)), unchecked((byte)(0x21)), unchecked((byte)(0xb0)), unchecked((byte)(0x3f)), unchecked((byte)(0x1b)), unchecked((byte)(0x89)), unchecked((byte)(0xff)), unchecked((byte)(0xeb)), unchecked((byte)(0x84)), unchecked((byte)(0x69)), unchecked((byte)(0x3a)), unchecked((byte)(0x9d)), unchecked((byte)(0xd7)), unchecked((byte)(0xd3)), unchecked((byte)(0x70)), unchecked((byte)(0x67)), unchecked((byte)(0x40)), unchecked((byte)(0xb5)), unchecked((byte)(0xde)), unchecked((byte)(0x5d)), unchecked((byte)(0x30)), unchecked((byte)(0x91)), unchecked((byte)(0xb1)), unchecked((byte)(0x78)), unchecked((byte)(0x11)), unchecked((byte)(0x01)), unchecked((byte)(0xe5)), unchecked((byte)(0x00)), unchecked((byte)(0x68)), unchecked((byte)(0x98)), unchecked((byte)(0xa0)), unchecked((byte)(0xc5)), unchecked((byte)(0x02)), unchecked((byte)(0xa6)), unchecked((byte)(0x74)), unchecked((byte)(0x2d)), unchecked((byte)(0x0b)), unchecked((byte)(0xa2)), unchecked((byte)(0x76)), unchecked((byte)(0xb3)), unchecked((byte)(0xbe)), unchecked((byte)(0xce)), unchecked((byte)(0xbd)), unchecked((byte)(0xae)), unchecked((byte)(0xe9)), unchecked((byte)(0x8a)), unchecked((byte)(0x31)), unchecked((byte)(0x1c)), unchecked((byte)(0xec)), unchecked((byte)(0xf1)), unchecked((byte)(0x99)), unchecked((byte)(0x94)), unchecked((byte)(0xaa)), unchecked((byte)(0xf6)), unchecked((byte)(0x26)), unchecked((byte)(0x2f)), unchecked((byte)(0xef)), unchecked((byte)(0xe8)), unchecked((byte)(0x8c)), unchecked((byte)(0x35)), unchecked((byte)(0x03)), unchecked((byte)(0xd4)), unchecked((byte)(0x7f)), unchecked((byte)(0xfb)), unchecked((byte)(0x05)), unchecked((byte)(0xc1)), unchecked((byte)(0x5e)), unchecked((byte)(0x90)), unchecked((byte)(0x20)), unchecked((byte)(0x3d)), unchecked((byte)(0x82)), unchecked((byte)(0xf7)), unchecked((byte)(0xea)), unchecked((byte)(0x0a)), unchecked((byte)(0x0d)), unchecked((byte)(0x7e)), unchecked((byte)(0xf8)), unchecked((byte)(0x50)), unchecked((byte)(0x1a)), unchecked((byte)(0xc4)), unchecked((byte)(0x07)), unchecked((byte)(0x57)), unchecked((byte)(0xb8)), unchecked((byte)(0x3c)), unchecked((byte)(0x62)), unchecked((byte)(0xe3)), unchecked((byte)(0xc8)), unchecked((byte)(0xac)), unchecked((byte)(0x52)), unchecked((byte)(0x64)), unchecked((byte)(0x10)), unchecked((byte)(0xd0)), unchecked((byte)(0xd9)), unchecked((byte)(0x13)), unchecked((byte)(0x0c)), unchecked((byte)(0x12)), unchecked((byte)(0x29)), unchecked((byte)(0x51)), unchecked((byte)(0xb9)), unchecked((byte)(0xcf)), unchecked((byte)(0xd6)), unchecked((byte)(0x73)), unchecked((byte)(0x8d)), unchecked((byte)(0x81)), unchecked((byte)(0x54)), unchecked((byte)(0xc0)), unchecked((byte)(0xed)), unchecked((byte)(0x4e)), unchecked((byte)(0x44)), unchecked((byte)(0xa7)), unchecked((byte)(0x2a)), unchecked((byte)(0x85)), unchecked((byte)(0x25)), unchecked((byte)(0xe6)), unchecked((byte)(0xca)), unchecked((byte)(0x7c)), unchecked((byte)(0x8b)), unchecked((byte)(0x56)), unchecked((byte)(0x80)) };
		S1 = new byte[] { unchecked((byte)(0xce)), unchecked((byte)(0xbb)), unchecked((byte)(0xeb)), unchecked((byte)(0x92)), unchecked((byte)(0xea)), unchecked((byte)(0xcb)), unchecked((byte)(0x13)), unchecked((byte)(0xc1)), unchecked((byte)(0xe9)), unchecked((byte)(0x3a)), unchecked((byte)(0xd6)), unchecked((byte)(0xb2)), unchecked((byte)(0xd2)), unchecked((byte)(0x90)), unchecked((byte)(0x17)), unchecked((byte)(0xf8)), unchecked((byte)(0x42)), unchecked((byte)(0x15)), unchecked((byte)(0x56)), unchecked((byte)(0xb4)), unchecked((byte)(0x65)), unchecked((byte)(0x1c)), unchecked((byte)(0x88)), unchecked((byte)(0x43)), unchecked((byte)(0xc5)), unchecked((byte)(0x5c)), unchecked((byte)(0x36)), unchecked((byte)(0xba)), unchecked((byte)(0xf5)), unchecked((byte)(0x57)), unchecked((byte)(0x67)), unchecked((byte)(0x8d)), unchecked((byte)(0x31)), unchecked((byte)(0xf6)), unchecked((byte)(0x64)), unchecked((byte)(0x58)), unchecked((byte)(0x9e)), unchecked((byte)(0xf4)), unchecked((byte)(0x22)), unchecked((byte)(0xaa)), unchecked((byte)(0x75)), unchecked((byte)(0x0f)), unchecked((byte)(0x02)), unchecked((byte)(0xb1)), unchecked((byte)(0xdf)), unchecked((byte)(0x6d)), unchecked((byte)(0x73)), unchecked((byte)(0x4d)), unchecked((byte)(0x7c)), unchecked((byte)(0x26)), unchecked((byte)(0x2e)), unchecked((byte)(0xf7)), unchecked((byte)(0x08)), unchecked((byte)(0x5d)), unchecked((byte)(0x44)), unchecked((byte)(0x3e)), unchecked((byte)(0x9f)), unchecked((byte)(0x14)), unchecked((byte)(0xc8)), unchecked((byte)(0xae)), unchecked((byte)(0x54)), unchecked((byte)(0x10)), unchecked((byte)(0xd8)), unchecked((byte)(0xbc)), unchecked((byte)(0x1a)), unchecked((byte)(0x6b)), unchecked((byte)(0x69)), unchecked((byte)(0xf3)), unchecked((byte)(0xbd)), unchecked((byte)(0x33)), unchecked((byte)(0xab)), unchecked((byte)(0xfa)), unchecked((byte)(0xd1)), unchecked((byte)(0x9b)), unchecked((byte)(0x68)), unchecked((byte)(0x4e)), unchecked((byte)(0x16)), unchecked((byte)(0x95)), unchecked((byte)(0x91)), unchecked((byte)(0xee)), unchecked((byte)(0x4c)), unchecked((byte)(0x63)), unchecked((byte)(0x8e)), unchecked((byte)(0x5b)), unchecked((byte)(0xcc)), unchecked((byte)(0x3c)), unchecked((byte)(0x19)), unchecked((byte)(0xa1)), unchecked((byte)(0x81)), unchecked((byte)(0x49)), unchecked((byte)(0x7b)), unchecked((byte)(0xd9)), unchecked((byte)(0x6f)), unchecked((byte)(0x37)), unchecked((byte)(0x60)), unchecked((byte)(0xca)), unchecked((byte)(0xe7)), unchecked((byte)(0x2b)), unchecked((byte)(0x48)), unchecked((byte)(0xfd)), unchecked((byte)(0x96)), unchecked((byte)(0x45)), unchecked((byte)(0xfc)), unchecked((byte)(0x41)), unchecked((byte)(0x12)), unchecked((byte)(0x0d)), unchecked((byte)(0x79)), unchecked((byte)(0xe5)), unchecked((byte)(0x89)), unchecked((byte)(0x8c)), unchecked((byte)(0xe3)), unchecked((byte)(0x20)), unchecked((byte)(0x30)), unchecked((byte)(0xdc)), unchecked((byte)(0xb7)), unchecked((byte)(0x6c)), unchecked((byte)(0x4a)), unchecked((byte)(0xb5)), unchecked((byte)(0x3f)), unchecked((byte)(0x97)), unchecked((byte)(0xd4)), unchecked((byte)(0x62)), unchecked((byte)(0x2d)), unchecked((byte)(0x06)), unchecked((byte)(0xa4)), unchecked((byte)(0xa5)), unchecked((byte)(0x83)), unchecked((byte)(0x5f)), unchecked((byte)(0x2a)), unchecked((byte)(0xda)), unchecked((byte)(0xc9)), unchecked((byte)(0x00)), unchecked((byte)(0x7e)), unchecked((byte)(0xa2)), unchecked((byte)(0x55)), unchecked((byte)(0xbf)), unchecked((byte)(0x11)), unchecked((byte)(0xd5)), unchecked((byte)(0x9c)), unchecked((byte)(0xcf)), unchecked((byte)(0x0e)), unchecked((byte)(0x0a)), unchecked((byte)(0x3d)), unchecked((byte)(0x51)), unchecked((byte)(0x7d)), unchecked((byte)(0x93)), unchecked((byte)(0x1b)), unchecked((byte)(0xfe)), unchecked((byte)(0xc4)), unchecked((byte)(0x47)), unchecked((byte)(0x09)), unchecked((byte)(0x86)), unchecked((byte)(0x0b)), unchecked((byte)(0x8f)), unchecked((byte)(0x9d)), unchecked((byte)(0x6a)), unchecked((byte)(0x07)), unchecked((byte)(0xb9)), unchecked((byte)(0xb0)), unchecked((byte)(0x98)), unchecked((byte)(0x18)), unchecked((byte)(0x32)), unchecked((byte)(0x71)), unchecked((byte)(0x4b)), unchecked((byte)(0xef)), unchecked((byte)(0x3b)), unchecked((byte)(0x70)), unchecked((byte)(0xa0)), unchecked((byte)(0xe4)), unchecked((byte)(0x40)), unchecked((byte)(0xff)), unchecked((byte)(0xc3)), unchecked((byte)(0xa9)), unchecked((byte)(0xe6)), unchecked((byte)(0x78)), unchecked((byte)(0xf9)), unchecked((byte)(0x8b)), unchecked((byte)(0x46)), unchecked((byte)(0x80)), unchecked((byte)(0x1e)), unchecked((byte)(0x38)), unchecked((byte)(0xe1)), unchecked((byte)(0xb8)), unchecked((byte)(0xa8)), unchecked((byte)(0xe0)), unchecked((byte)(0x0c)), unchecked((byte)(0x23)), unchecked((byte)(0x76)), unchecked((byte)(0x1d)), unchecked((byte)(0x25)), unchecked((byte)(0x24)), unchecked((byte)(0x05)), unchecked((byte)(0xf1)), unchecked((byte)(0x6e)), unchecked((byte)(0x94)), unchecked((byte)(0x28)), unchecked((byte)(0x9a)), unchecked((byte)(0x84)), unchecked((byte)(0xe8)), unchecked((byte)(0xa3)), unchecked((byte)(0x4f)), unchecked((byte)(0x77)), unchecked((byte)(0xd3)), unchecked((byte)(0x85)), unchecked((byte)(0xe2)), unchecked((byte)(0x52)), unchecked((byte)(0xf2)), unchecked((byte)(0x82)), unchecked((byte)(0x50)), unchecked((byte)(0x7a)), unchecked((byte)(0x2f)), unchecked((byte)(0x74)), unchecked((byte)(0x53)), unchecked((byte)(0xb3)), unchecked((byte)(0x61)), unchecked((byte)(0xaf)), unchecked((byte)(0x39)), unchecked((byte)(0x35)), unchecked((byte)(0xde)), unchecked((byte)(0xcd)), unchecked((byte)(0x1f)), unchecked((byte)(0x99)), unchecked((byte)(0xac)), unchecked((byte)(0xad)), unchecked((byte)(0x72)), unchecked((byte)(0x2c)), unchecked((byte)(0xdd)), unchecked((byte)(0xd0)), unchecked((byte)(0x87)), unchecked((byte)(0xbe)), unchecked((byte)(0x5e)), unchecked((byte)(0xa6)), unchecked((byte)(0xec)), unchecked((byte)(0x04)), unchecked((byte)(0xc6)), unchecked((byte)(0x03)), unchecked((byte)(0x34)), unchecked((byte)(0xfb)), unchecked((byte)(0xdb)), unchecked((byte)(0x59)), unchecked((byte)(0xb6)), unchecked((byte)(0xc2)), unchecked((byte)(0x01)), unchecked((byte)(0xf0)), unchecked((byte)(0x5a)), unchecked((byte)(0xed)), unchecked((byte)(0xa7)), unchecked((byte)(0x66)), unchecked((byte)(0x21)), unchecked((byte)(0x7f)), unchecked((byte)(0x8a)), unchecked((byte)(0x27)), unchecked((byte)(0xc7)), unchecked((byte)(0xc0)), unchecked((byte)(0x29)), unchecked((byte)(0xd7)) };
		S2 = new byte[] { unchecked((byte)(0x93)), unchecked((byte)(0xd9)), unchecked((byte)(0x9a)), unchecked((byte)(0xb5)), unchecked((byte)(0x98)), unchecked((byte)(0x22)), unchecked((byte)(0x45)), unchecked((byte)(0xfc)), unchecked((byte)(0xba)), unchecked((byte)(0x6a)), unchecked((byte)(0xdf)), unchecked((byte)(0x02)), unchecked((byte)(0x9f)), unchecked((byte)(0xdc)), unchecked((byte)(0x51)), unchecked((byte)(0x59)), unchecked((byte)(0x4a)), unchecked((byte)(0x17)), unchecked((byte)(0x2b)), unchecked((byte)(0xc2)), unchecked((byte)(0x94)), unchecked((byte)(0xf4)), unchecked((byte)(0xbb)), unchecked((byte)(0xa3)), unchecked((byte)(0x62)), unchecked((byte)(0xe4)), unchecked((byte)(0x71)), unchecked((byte)(0xd4)), unchecked((byte)(0xcd)), unchecked((byte)(0x70)), unchecked((byte)(0x16)), unchecked((byte)(0xe1)), unchecked((byte)(0x49)), unchecked((byte)(0x3c)), unchecked((byte)(0xc0)), unchecked((byte)(0xd8)), unchecked((byte)(0x5c)), unchecked((byte)(0x9b)), unchecked((byte)(0xad)), unchecked((byte)(0x85)), unchecked((byte)(0x53)), unchecked((byte)(0xa1)), unchecked((byte)(0x7a)), unchecked((byte)(0xc8)), unchecked((byte)(0x2d)), unchecked((byte)(0xe0)), unchecked((byte)(0xd1)), unchecked((byte)(0x72)), unchecked((byte)(0xa6)), unchecked((byte)(0x2c)), unchecked((byte)(0xc4)), unchecked((byte)(0xe3)), unchecked((byte)(0x76)), unchecked((byte)(0x78)), unchecked((byte)(0xb7)), unchecked((byte)(0xb4)), unchecked((byte)(0x09)), unchecked((byte)(0x3b)), unchecked((byte)(0x0e)), unchecked((byte)(0x41)), unchecked((byte)(0x4c)), unchecked((byte)(0xde)), unchecked((byte)(0xb2)), unchecked((byte)(0x90)), unchecked((byte)(0x25)), unchecked((byte)(0xa5)), unchecked((byte)(0xd7)), unchecked((byte)(0x03)), unchecked((byte)(0x11)), unchecked((byte)(0x00)), unchecked((byte)(0xc3)), unchecked((byte)(0x2e)), unchecked((byte)(0x92)), unchecked((byte)(0xef)), unchecked((byte)(0x4e)), unchecked((byte)(0x12)), unchecked((byte)(0x9d)), unchecked((byte)(0x7d)), unchecked((byte)(0xcb)), unchecked((byte)(0x35)), unchecked((byte)(0x10)), unchecked((byte)(0xd5)), unchecked((byte)(0x4f)), unchecked((byte)(0x9e)), unchecked((byte)(0x4d)), unchecked((byte)(0xa9)), unchecked((byte)(0x55)), unchecked((byte)(0xc6)), unchecked((byte)(0xd0)), unchecked((byte)(0x7b)), unchecked((byte)(0x18)), unchecked((byte)(0x97)), unchecked((byte)(0xd3)), unchecked((byte)(0x36)), unchecked((byte)(0xe6)), unchecked((byte)(0x48)), unchecked((byte)(0x56)), unchecked((byte)(0x81)), unchecked((byte)(0x8f)), unchecked((byte)(0x77)), unchecked((byte)(0xcc)), unchecked((byte)(0x9c)), unchecked((byte)(0xb9)), unchecked((byte)(0xe2)), unchecked((byte)(0xac)), unchecked((byte)(0xb8)), unchecked((byte)(0x2f)), unchecked((byte)(0x15)), unchecked((byte)(0xa4)), unchecked((byte)(0x7c)), unchecked((byte)(0xda)), unchecked((byte)(0x38)), unchecked((byte)(0x1e)), unchecked((byte)(0x0b)), unchecked((byte)(0x05)), unchecked((byte)(0xd6)), unchecked((byte)(0x14)), unchecked((byte)(0x6e)), unchecked((byte)(0x6c)), unchecked((byte)(0x7e)), unchecked((byte)(0x66)), unchecked((byte)(0xfd)), unchecked((byte)(0xb1)), unchecked((byte)(0xe5)), unchecked((byte)(0x60)), unchecked((byte)(0xaf)), unchecked((byte)(0x5e)), unchecked((byte)(0x33)), unchecked((byte)(0x87)), unchecked((byte)(0xc9)), unchecked((byte)(0xf0)), unchecked((byte)(0x5d)), unchecked((byte)(0x6d)), unchecked((byte)(0x3f)), unchecked((byte)(0x88)), unchecked((byte)(0x8d)), unchecked((byte)(0xc7)), unchecked((byte)(0xf7)), unchecked((byte)(0x1d)), unchecked((byte)(0xe9)), unchecked((byte)(0xec)), unchecked((byte)(0xed)), unchecked((byte)(0x80)), unchecked((byte)(0x29)), unchecked((byte)(0x27)), unchecked((byte)(0xcf)), unchecked((byte)(0x99)), unchecked((byte)(0xa8)), unchecked((byte)(0x50)), unchecked((byte)(0x0f)), unchecked((byte)(0x37)), unchecked((byte)(0x24)), unchecked((byte)(0x28)), unchecked((byte)(0x30)), unchecked((byte)(0x95)), unchecked((byte)(0xd2)), unchecked((byte)(0x3e)), unchecked((byte)(0x5b)), unchecked((byte)(0x40)), unchecked((byte)(0x83)), unchecked((byte)(0xb3)), unchecked((byte)(0x69)), unchecked((byte)(0x57)), unchecked((byte)(0x1f)), unchecked((byte)(0x07)), unchecked((byte)(0x1c)), unchecked((byte)(0x8a)), unchecked((byte)(0xbc)), unchecked((byte)(0x20)), unchecked((byte)(0xeb)), unchecked((byte)(0xce)), unchecked((byte)(0x8e)), unchecked((byte)(0xab)), unchecked((byte)(0xee)), unchecked((byte)(0x31)), unchecked((byte)(0xa2)), unchecked((byte)(0x73)), unchecked((byte)(0xf9)), unchecked((byte)(0xca)), unchecked((byte)(0x3a)), unchecked((byte)(0x1a)), unchecked((byte)(0xfb)), unchecked((byte)(0x0d)), unchecked((byte)(0xc1)), unchecked((byte)(0xfe)), unchecked((byte)(0xfa)), unchecked((byte)(0xf2)), unchecked((byte)(0x6f)), unchecked((byte)(0xbd)), unchecked((byte)(0x96)), unchecked((byte)(0xdd)), unchecked((byte)(0x43)), unchecked((byte)(0x52)), unchecked((byte)(0xb6)), unchecked((byte)(0x08)), unchecked((byte)(0xf3)), unchecked((byte)(0xae)), unchecked((byte)(0xbe)), unchecked((byte)(0x19)), unchecked((byte)(0x89)), unchecked((byte)(0x32)), unchecked((byte)(0x26)), unchecked((byte)(0xb0)), unchecked((byte)(0xea)), unchecked((byte)(0x4b)), unchecked((byte)(0x64)), unchecked((byte)(0x84)), unchecked((byte)(0x82)), unchecked((byte)(0x6b)), unchecked((byte)(0xf5)), unchecked((byte)(0x79)), unchecked((byte)(0xbf)), unchecked((byte)(0x01)), unchecked((byte)(0x5f)), unchecked((byte)(0x75)), unchecked((byte)(0x63)), unchecked((byte)(0x1b)), unchecked((byte)(0x23)), unchecked((byte)(0x3d)), unchecked((byte)(0x68)), unchecked((byte)(0x2a)), unchecked((byte)(0x65)), unchecked((byte)(0xe8)), unchecked((byte)(0x91)), unchecked((byte)(0xf6)), unchecked((byte)(0xff)), unchecked((byte)(0x13)), unchecked((byte)(0x58)), unchecked((byte)(0xf1)), unchecked((byte)(0x47)), unchecked((byte)(0x0a)), unchecked((byte)(0x7f)), unchecked((byte)(0xc5)), unchecked((byte)(0xa7)), unchecked((byte)(0xe7)), unchecked((byte)(0x61)), unchecked((byte)(0x5a)), unchecked((byte)(0x06)), unchecked((byte)(0x46)), unchecked((byte)(0x44)), unchecked((byte)(0x42)), unchecked((byte)(0x04)), unchecked((byte)(0xa0)), unchecked((byte)(0xdb)), unchecked((byte)(0x39)), unchecked((byte)(0x86)), unchecked((byte)(0x54)), unchecked((byte)(0xaa)), unchecked((byte)(0x8c)), unchecked((byte)(0x34)), unchecked((byte)(0x21)), unchecked((byte)(0x8b)), unchecked((byte)(0xf8)), unchecked((byte)(0x0c)), unchecked((byte)(0x74)), unchecked((byte)(0x67)) };
		S3 = new byte[] { unchecked((byte)(0x68)), unchecked((byte)(0x8d)), unchecked((byte)(0xca)), unchecked((byte)(0x4d)), unchecked((byte)(0x73)), unchecked((byte)(0x4b)), unchecked((byte)(0x4e)), unchecked((byte)(0x2a)), unchecked((byte)(0xd4)), unchecked((byte)(0x52)), unchecked((byte)(0x26)), unchecked((byte)(0xb3)), unchecked((byte)(0x54)), unchecked((byte)(0x1e)), unchecked((byte)(0x19)), unchecked((byte)(0x1f)), unchecked((byte)(0x22)), unchecked((byte)(0x03)), unchecked((byte)(0x46)), unchecked((byte)(0x3d)), unchecked((byte)(0x2d)), unchecked((byte)(0x4a)), unchecked((byte)(0x53)), unchecked((byte)(0x83)), unchecked((byte)(0x13)), unchecked((byte)(0x8a)), unchecked((byte)(0xb7)), unchecked((byte)(0xd5)), unchecked((byte)(0x25)), unchecked((byte)(0x79)), unchecked((byte)(0xf5)), unchecked((byte)(0xbd)), unchecked((byte)(0x58)), unchecked((byte)(0x2f)), unchecked((byte)(0x0d)), unchecked((byte)(0x02)), unchecked((byte)(0xed)), unchecked((byte)(0x51)), unchecked((byte)(0x9e)), unchecked((byte)(0x11)), unchecked((byte)(0xf2)), unchecked((byte)(0x3e)), unchecked((byte)(0x55)), unchecked((byte)(0x5e)), unchecked((byte)(0xd1)), unchecked((byte)(0x16)), unchecked((byte)(0x3c)), unchecked((byte)(0x66)), unchecked((byte)(0x70)), unchecked((byte)(0x5d)), unchecked((byte)(0xf3)), unchecked((byte)(0x45)), unchecked((byte)(0x40)), unchecked((byte)(0xcc)), unchecked((byte)(0xe8)), unchecked((byte)(0x94)), unchecked((byte)(0x56)), unchecked((byte)(0x08)), unchecked((byte)(0xce)), unchecked((byte)(0x1a)), unchecked((byte)(0x3a)), unchecked((byte)(0xd2)), unchecked((byte)(0xe1)), unchecked((byte)(0xdf)), unchecked((byte)(0xb5)), unchecked((byte)(0x38)), unchecked((byte)(0x6e)), unchecked((byte)(0x0e)), unchecked((byte)(0xe5)), unchecked((byte)(0xf4)), unchecked((byte)(0xf9)), unchecked((byte)(0x86)), unchecked((byte)(0xe9)), unchecked((byte)(0x4f)), unchecked((byte)(0xd6)), unchecked((byte)(0x85)), unchecked((byte)(0x23)), unchecked((byte)(0xcf)), unchecked((byte)(0x32)), unchecked((byte)(0x99)), unchecked((byte)(0x31)), unchecked((byte)(0x14)), unchecked((byte)(0xae)), unchecked((byte)(0xee)), unchecked((byte)(0xc8)), unchecked((byte)(0x48)), unchecked((byte)(0xd3)), unchecked((byte)(0x30)), unchecked((byte)(0xa1)), unchecked((byte)(0x92)), unchecked((byte)(0x41)), unchecked((byte)(0xb1)), unchecked((byte)(0x18)), unchecked((byte)(0xc4)), unchecked((byte)(0x2c)), unchecked((byte)(0x71)), unchecked((byte)(0x72)), unchecked((byte)(0x44)), unchecked((byte)(0x15)), unchecked((byte)(0xfd)), unchecked((byte)(0x37)), unchecked((byte)(0xbe)), unchecked((byte)(0x5f)), unchecked((byte)(0xaa)), unchecked((byte)(0x9b)), unchecked((byte)(0x88)), unchecked((byte)(0xd8)), unchecked((byte)(0xab)), unchecked((byte)(0x89)), unchecked((byte)(0x9c)), unchecked((byte)(0xfa)), unchecked((byte)(0x60)), unchecked((byte)(0xea)), unchecked((byte)(0xbc)), unchecked((byte)(0x62)), unchecked((byte)(0x0c)), unchecked((byte)(0x24)), unchecked((byte)(0xa6)), unchecked((byte)(0xa8)), unchecked((byte)(0xec)), unchecked((byte)(0x67)), unchecked((byte)(0x20)), unchecked((byte)(0xdb)), unchecked((byte)(0x7c)), unchecked((byte)(0x28)), unchecked((byte)(0xdd)), unchecked((byte)(0xac)), unchecked((byte)(0x5b)), unchecked((byte)(0x34)), unchecked((byte)(0x7e)), unchecked((byte)(0x10)), unchecked((byte)(0xf1)), unchecked((byte)(0x7b)), unchecked((byte)(0x8f)), unchecked((byte)(0x63)), unchecked((byte)(0xa0)), unchecked((byte)(0x05)), unchecked((byte)(0x9a)), unchecked((byte)(0x43)), unchecked((byte)(0x77)), unchecked((byte)(0x21)), unchecked((byte)(0xbf)), unchecked((byte)(0x27)), unchecked((byte)(0x09)), unchecked((byte)(0xc3)), unchecked((byte)(0x9f)), unchecked((byte)(0xb6)), unchecked((byte)(0xd7)), unchecked((byte)(0x29)), unchecked((byte)(0xc2)), unchecked((byte)(0xeb)), unchecked((byte)(0xc0)), unchecked((byte)(0xa4)), unchecked((byte)(0x8b)), unchecked((byte)(0x8c)), unchecked((byte)(0x1d)), unchecked((byte)(0xfb)), unchecked((byte)(0xff)), unchecked((byte)(0xc1)), unchecked((byte)(0xb2)), unchecked((byte)(0x97)), unchecked((byte)(0x2e)), unchecked((byte)(0xf8)), unchecked((byte)(0x65)), unchecked((byte)(0xf6)), unchecked((byte)(0x75)), unchecked((byte)(0x07)), unchecked((byte)(0x04)), unchecked((byte)(0x49)), unchecked((byte)(0x33)), unchecked((byte)(0xe4)), unchecked((byte)(0xd9)), unchecked((byte)(0xb9)), unchecked((byte)(0xd0)), unchecked((byte)(0x42)), unchecked((byte)(0xc7)), unchecked((byte)(0x6c)), unchecked((byte)(0x90)), unchecked((byte)(0x00)), unchecked((byte)(0x8e)), unchecked((byte)(0x6f)), unchecked((byte)(0x50)), unchecked((byte)(0x01)), unchecked((byte)(0xc5)), unchecked((byte)(0xda)), unchecked((byte)(0x47)), unchecked((byte)(0x3f)), unchecked((byte)(0xcd)), unchecked((byte)(0x69)), unchecked((byte)(0xa2)), unchecked((byte)(0xe2)), unchecked((byte)(0x7a)), unchecked((byte)(0xa7)), unchecked((byte)(0xc6)), unchecked((byte)(0x93)), unchecked((byte)(0x0f)), unchecked((byte)(0x0a)), unchecked((byte)(0x06)), unchecked((byte)(0xe6)), unchecked((byte)(0x2b)), unchecked((byte)(0x96)), unchecked((byte)(0xa3)), unchecked((byte)(0x1c)), unchecked((byte)(0xaf)), unchecked((byte)(0x6a)), unchecked((byte)(0x12)), unchecked((byte)(0x84)), unchecked((byte)(0x39)), unchecked((byte)(0xe7)), unchecked((byte)(0xb0)), unchecked((byte)(0x82)), unchecked((byte)(0xf7)), unchecked((byte)(0xfe)), unchecked((byte)(0x9d)), unchecked((byte)(0x87)), unchecked((byte)(0x5c)), unchecked((byte)(0x81)), unchecked((byte)(0x35)), unchecked((byte)(0xde)), unchecked((byte)(0xb4)), unchecked((byte)(0xa5)), unchecked((byte)(0xfc)), unchecked((byte)(0x80)), unchecked((byte)(0xef)), unchecked((byte)(0xcb)), unchecked((byte)(0xbb)), unchecked((byte)(0x6b)), unchecked((byte)(0x76)), unchecked((byte)(0xba)), unchecked((byte)(0x5a)), unchecked((byte)(0x7d)), unchecked((byte)(0x78)), unchecked((byte)(0x0b)), unchecked((byte)(0x95)), unchecked((byte)(0xe3)), unchecked((byte)(0xad)), unchecked((byte)(0x74)), unchecked((byte)(0x98)), unchecked((byte)(0x3b)), unchecked((byte)(0x36)), unchecked((byte)(0x64)), unchecked((byte)(0x6d)), unchecked((byte)(0xdc)), unchecked((byte)(0xf0)), unchecked((byte)(0x59)), unchecked((byte)(0xa9)), unchecked((byte)(0x4c)), unchecked((byte)(0x17)), unchecked((byte)(0x7f)), unchecked((byte)(0x91)), unchecked((byte)(0xb8)), unchecked((byte)(0xc9)), unchecked((byte)(0x57)), unchecked((byte)(0x1b)), unchecked((byte)(0xe0)), unchecked((byte)(0x61)) };
		T0 = new long[256];
		T1 = new long[256];
		T2 = new long[256];
		T3 = new long[256];
		T4 = new long[256];
		T5 = new long[256];
		T6 = new long[256];
		T7 = new long[256];
		{
			for (int b = 0; b < 256; ++b) {
				T0[b] = MixColumn((long)(S0[b] & 0xFF));
				T1[b] = MixColumn((long)(S1[b] & 0xFF) << 8);
				T2[b] = MixColumn((long)(S2[b] & 0xFF) << 16);
				T3[b] = MixColumn((long)(S3[b] & 0xFF) << 24);
				T4[b] = MixColumn((long)(S0[b] & 0xFF) << 32);
				T5[b] = MixColumn((long)(S1[b] & 0xFF) << 40);
				T6[b] = MixColumn((long)(S2[b] & 0xFF) << 48);
				T7[b] = MixColumn((long)(S3[b] & 0xFF) << 56);
			}
		}
	}
}
