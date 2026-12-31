namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// implementation of Keccak based on following KeccakNISTInterface.c from https://keccak.noekeon.org/
/// </summary>
/// <remarks>
/// Following the naming conventions used in the C source code to enable easy review of the implementation.
/// </remarks>
public partial class KeccakDigest : IExtendedDigest {
	private static long[] KeccakRoundConstants = new long[] { 0x0000000000000001L, 0x0000000000008082L, unchecked((long)0x800000000000808aUL), unchecked((long)0x8000000080008000UL), 0x000000000000808bL, 0x0000000080000001L, unchecked((long)0x8000000080008081UL), unchecked((long)0x8000000000008009UL), 0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL, 0x000000008000808bL, unchecked((long)0x800000000000008bUL), unchecked((long)0x8000000000008089UL), unchecked((long)0x8000000000008003UL), unchecked((long)0x8000000000008002UL), unchecked((long)0x8000000000000080UL), 0x000000000000800aL, unchecked((long)0x800000008000000aUL), unchecked((long)0x8000000080008081UL), unchecked((long)0x8000000000008080UL), 0x0000000080000001L, unchecked((long)0x8000000080008008UL) };

	protected CryptoServicePurpose purpose;

	protected long[] state = new long[25];

	protected byte[] dataQueue = new byte[192];

	protected int rate;

	protected int bitsInQueue;

	protected internal int fixedOutputLength;

	protected bool squeezing;

	// Number of bytes of the current squeeze block already materialised into dataQueue
	// (always a multiple of 8). KeccakExtract permutes but defers the long->byte packing;
	// squeeze() materialises only the lanes it actually consumes. Consumers that squeeze
	// less than a full rate block (SHA3-256, the many N-byte SLH-DSA tweakable hashes,
	// small cSHAKE/KMAC outputs) avoid packing the discarded tail of the block.
	private int queuePacked;

	public KeccakDigest() : this(288, CryptoServicePurpose.Any) {
	}

	public KeccakDigest(CryptoServicePurpose purpose) : this(288, purpose) {
	}

	public KeccakDigest(int bitLength) : this(bitLength, CryptoServicePurpose.Any) {
	}

	public KeccakDigest(int bitLength, CryptoServicePurpose purpose) {
		this.purpose = purpose;
		Init(bitLength);
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
	}

	public KeccakDigest(KeccakDigest source) {
		this.purpose = source.purpose;
		JavaSystem.Arraycopy(source.state, 0, this.state, 0, source.state.Length);
		JavaSystem.Arraycopy(source.dataQueue, 0, this.dataQueue, 0, source.dataQueue.Length);
		this.rate = source.rate;
		this.bitsInQueue = source.bitsInQueue;
		this.fixedOutputLength = source.fixedOutputLength;
		this.squeezing = source.squeezing;
		this.queuePacked = source.queuePacked;
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
	}

	protected KeccakDigest(byte[] encodedState) {
		purpose = GetCryptoServicePurpose(encodedState[0]);
		int encOff = 1;
		Pack.BigEndianToLong(encodedState, encOff, state, 0, state.Length);
		encOff += state.Length * 8;
		JavaSystem.Arraycopy(encodedState, encOff, dataQueue, 0, dataQueue.Length);
		encOff += dataQueue.Length;
		rate = Pack.BigEndianToInt(encodedState, encOff);
		encOff += 4;
		bitsInQueue = Pack.BigEndianToInt(encodedState, encOff);
		encOff += 4;
		fixedOutputLength = Pack.BigEndianToInt(encodedState, encOff);
		encOff += 4;
		squeezing = encodedState[encOff] != 0;
		// getEncodedState fully materialises dataQueue before serialising, so the restored
		// queue is complete for the current block.
		queuePacked = rate >>> 3;
	}

	protected KeccakDigest(byte[] encodedState, CryptoServicePurpose purpose) : this(encodedState) {
		if (!this.purpose.Equals(purpose)) {
			throw new System.InvalidOperationException("digest encoded for a different purpose");
		}
	}

	private static CryptoServicePurpose GetCryptoServicePurpose(byte b) {
		return CryptoServicePurpose.ForCode((sbyte)b);
	}

	protected virtual void CopyIn(KeccakDigest source) {
		if (this.purpose != source.purpose) {
			throw new System.ArgumentException("attempt to copy digest of different purpose");
		}
		JavaSystem.Arraycopy(source.state, 0, this.state, 0, source.state.Length);
		JavaSystem.Arraycopy(source.dataQueue, 0, this.dataQueue, 0, source.dataQueue.Length);
		this.rate = source.rate;
		this.bitsInQueue = source.bitsInQueue;
		this.fixedOutputLength = source.fixedOutputLength;
		this.squeezing = source.squeezing;
		this.queuePacked = source.queuePacked;
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
	}

	public virtual string AlgorithmName {
		get {
			return "Keccak-" + fixedOutputLength;
		}
	}

	public virtual int GetDigestSize() {
		return fixedOutputLength / 8;
	}

	public virtual void Update(byte @in) {
		Absorb(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		Absorb(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		Squeeze(@out, outOff, fixedOutputLength);
		Reset();
		return GetDigestSize();
	}

	/*
	 * TODO Possible API change to support partial-byte suffixes.
	 */
	protected virtual int DoFinal(byte[] @out, int outOff, byte partialByte, int partialBits) {
		if (partialBits > 0) {
			AbsorbBits((sbyte)partialByte, partialBits);
		}
		Squeeze(@out, outOff, fixedOutputLength);
		Reset();
		return GetDigestSize();
	}

	public virtual void Reset() {
		Init(fixedOutputLength);
	}

	/// <summary>Return the size of block that the compression function is applied to in bytes.</summary>
	/// <value>internal byte length of a block.</value>
	public virtual int ByteLength {
		get {
			return rate / 8;
		}
	}

	private void Init(int bitLength) {
		switch (bitLength) {
		case 128:
		case 224:
		case 256:
		case 288:
		case 384:
		case 512:
			InitSponge(1600 - (bitLength << 1));
			break;
		default:
			throw new System.ArgumentException("bitLength must be one of 128, 224, 256, 288, 384, or 512.");
		}
	}

	private void InitSponge(int rate) {
		if ((rate <= 0) || (rate >= 1600) || ((rate % 64) != 0)) {
			throw new System.InvalidOperationException("invalid rate value");
		}
		this.rate = rate;
		for (int i = 0; i < state.Length; ++i) {
			state[i] = 0L;
		}
		Arrays.Fill(this.dataQueue, unchecked((byte)(0)));
		this.bitsInQueue = 0;
		this.queuePacked = 0;
		this.squeezing = false;
		this.fixedOutputLength = (1600 - rate) / 2;
	}

	protected virtual void Absorb(byte data) {
		if ((bitsInQueue % 8) != 0) {
			throw new System.InvalidOperationException("attempt to absorb with odd length queue");
		}
		if (squeezing) {
			throw new System.InvalidOperationException("attempt to absorb while squeezing");
		}
		dataQueue[bitsInQueue >>> 3] = data;
		if ((bitsInQueue += 8) == rate) {
			KeccakAbsorb(dataQueue, 0);
			bitsInQueue = 0;
		}
	}

	protected virtual void Absorb(byte[] data, int off, int len) {
		if ((bitsInQueue % 8) != 0) {
			throw new System.InvalidOperationException("attempt to absorb with odd length queue");
		}
		if (squeezing) {
			throw new System.InvalidOperationException("attempt to absorb while squeezing");
		}
		int bytesInQueue = bitsInQueue >>> 3;
		int rateBytes = rate >>> 3;
		int available = rateBytes - bytesInQueue;
		if (len < available) {
			JavaSystem.Arraycopy(data, off, dataQueue, bytesInQueue, len);
			this.bitsInQueue += len << 3;
			return;
		}
		int count = 0;
		if (bytesInQueue > 0) {
			JavaSystem.Arraycopy(data, off, dataQueue, bytesInQueue, available);
			count += available;
			KeccakAbsorb(dataQueue, 0);
		}
		int remaining;
		while ((remaining = (len - count)) >= rateBytes) {
			KeccakAbsorb(data, off + count);
			count += rateBytes;
		}
		JavaSystem.Arraycopy(data, off + count, dataQueue, 0, remaining);
		this.bitsInQueue = remaining << 3;
	}

	protected virtual void AbsorbBits(int data, int bits) {
		if (bits < 1 || bits > 7) {
			throw new System.ArgumentException("'bits' must be in the range 1 to 7");
		}
		if ((bitsInQueue % 8) != 0) {
			throw new System.InvalidOperationException("attempt to absorb with odd length queue");
		}
		if (squeezing) {
			throw new System.InvalidOperationException("attempt to absorb while squeezing");
		}
		int mask = (1 << bits) - 1;
		dataQueue[bitsInQueue >>> 3] = (byte)(data & mask);
		// NOTE: After this, bitsInQueue is no longer a multiple of 8, so no more absorbs will work
		bitsInQueue += bits;
	}

	private void PadAndSwitchToSqueezingPhase() {
		dataQueue[bitsInQueue >>> 3] |= (byte)(1 << (bitsInQueue & 7));
		if (++bitsInQueue == rate) {
			KeccakAbsorb(dataQueue, 0);
		}
		else {
			int full = bitsInQueue >>> 6;
			int partial = bitsInQueue & 63;
			int off = 0;
			for (int i = 0; i < full; ++i) {
				state[i] ^= Pack.LittleEndianToLong(dataQueue, off);
				off += 8;
			}
			if (partial > 0) {
				long mask = (1L << partial) - 1L;
				state[full] ^= Pack.LittleEndianToLong(dataQueue, off) & mask;
			}
		}
		state[(rate - 1) >>> 6] ^= (1L << 63);
		bitsInQueue = 0;
		squeezing = true;
	}

	protected virtual void Squeeze(byte[] output, int offset, long outputLength) {
		if (!squeezing) {
			PadAndSwitchToSqueezingPhase();
		}
		if ((outputLength % 8) != 0) {
			throw new System.InvalidOperationException("outputLength not a multiple of 8");
		}
		long i = 0;
		while (i < outputLength) {
			if (bitsInQueue == 0) {
				KeccakExtract();
			}
			int partialBlock = (int)JavaMath.Min((long)bitsInQueue, outputLength - i);
			int srcOff = (rate - bitsInQueue) / 8;
			int nBytes = partialBlock / 8;
			EnsureQueuePacked(srcOff + nBytes);
			JavaSystem.Arraycopy(dataQueue, srcOff, output, offset + (int)(i / 8), nBytes);
			bitsInQueue -= partialBlock;
			i += partialBlock;
		}
	}

	/// <summary>
	/// Materialise (little-endian) the state lanes covering the first <c>needBytes</c> bytes of
	/// the current squeeze block into dataQueue, picking up where a previous call left off. Always
	/// packs whole lanes, so consumers reading less than a full rate block skip packing the
	/// discarded tail. Reads the (squeeze-stable) state, so the produced bytes are identical to
	/// eagerly packing the whole block.
	/// </summary>
	private void EnsureQueuePacked(int needBytes) {
		if (queuePacked < needBytes) {
			int startLong = queuePacked >>> 3;
			int endLong = (needBytes + 7) >>> 3;
			Pack.LongToLittleEndian(state, startLong, endLong - startLong, dataQueue, queuePacked);
			queuePacked = endLong << 3;
		}
	}

	private void KeccakAbsorb(byte[] data, int off) {
		//        assert 0 == bitsInQueue || (dataQueue == data && 0 == off);
		int count = rate >>> 6;
		for (int i = 0; i < count; ++i) {
			state[i] ^= Pack.LittleEndianToLong(data, off);
			off += 8;
		}
		KeccakPermutation();
	}

	private void KeccakExtract() {
		//        assert 0 == bitsInQueue;
		KeccakPermutation();
		// Defer packing state -> dataQueue until squeeze() knows how many lanes it will read.
		this.queuePacked = 0;
		this.bitsInQueue = rate;
	}

	private void KeccakPermutation() {
		long[] A = state;
		long a00 = A[0];
		long a01 = A[1];
		long a02 = A[2];
		long a03 = A[3];
		long a04 = A[4];
		long a05 = A[5];
		long a06 = A[6];
		long a07 = A[7];
		long a08 = A[8];
		long a09 = A[9];
		long a10 = A[10];
		long a11 = A[11];
		long a12 = A[12];
		long a13 = A[13];
		long a14 = A[14];
		long a15 = A[15];
		long a16 = A[16];
		long a17 = A[17];
		long a18 = A[18];
		long a19 = A[19];
		long a20 = A[20];
		long a21 = A[21];
		long a22 = A[22];
		long a23 = A[23];
		long a24 = A[24];
		for (int i = 0; i < 24; i++) {
			// theta
			long c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20;
			long c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21;
			long c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22;
			long c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23;
			long c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;
			long d1 = (c1 << 1 | c1 >>> -1) ^ c4;
			long d2 = (c2 << 1 | c2 >>> -1) ^ c0;
			long d3 = (c3 << 1 | c3 >>> -1) ^ c1;
			long d4 = (c4 << 1 | c4 >>> -1) ^ c2;
			long d0 = (c0 << 1 | c0 >>> -1) ^ c3;
			a00 ^= d1;
			a05 ^= d1;
			a10 ^= d1;
			a15 ^= d1;
			a20 ^= d1;
			a01 ^= d2;
			a06 ^= d2;
			a11 ^= d2;
			a16 ^= d2;
			a21 ^= d2;
			a02 ^= d3;
			a07 ^= d3;
			a12 ^= d3;
			a17 ^= d3;
			a22 ^= d3;
			a03 ^= d4;
			a08 ^= d4;
			a13 ^= d4;
			a18 ^= d4;
			a23 ^= d4;
			a04 ^= d0;
			a09 ^= d0;
			a14 ^= d0;
			a19 ^= d0;
			a24 ^= d0;
			// rho/pi
			c1 = a01 << 1 | a01 >>> 63;
			a01 = a06 << 44 | a06 >>> 20;
			a06 = a09 << 20 | a09 >>> 44;
			a09 = a22 << 61 | a22 >>> 3;
			a22 = a14 << 39 | a14 >>> 25;
			a14 = a20 << 18 | a20 >>> 46;
			a20 = a02 << 62 | a02 >>> 2;
			a02 = a12 << 43 | a12 >>> 21;
			a12 = a13 << 25 | a13 >>> 39;
			a13 = a19 << 8 | a19 >>> 56;
			a19 = a23 << 56 | a23 >>> 8;
			a23 = a15 << 41 | a15 >>> 23;
			a15 = a04 << 27 | a04 >>> 37;
			a04 = a24 << 14 | a24 >>> 50;
			a24 = a21 << 2 | a21 >>> 62;
			a21 = a08 << 55 | a08 >>> 9;
			a08 = a16 << 45 | a16 >>> 19;
			a16 = a05 << 36 | a05 >>> 28;
			a05 = a03 << 28 | a03 >>> 36;
			a03 = a18 << 21 | a18 >>> 43;
			a18 = a17 << 15 | a17 >>> 49;
			a17 = a11 << 10 | a11 >>> 54;
			a11 = a07 << 6 | a07 >>> 58;
			a07 = a10 << 3 | a10 >>> 61;
			a10 = c1;
			// chi
			c0 = a00 ^ (~a01 & a02);
			c1 = a01 ^ (~a02 & a03);
			a02 ^= ~a03 & a04;
			a03 ^= ~a04 & a00;
			a04 ^= ~a00 & a01;
			a00 = c0;
			a01 = c1;
			c0 = a05 ^ (~a06 & a07);
			c1 = a06 ^ (~a07 & a08);
			a07 ^= ~a08 & a09;
			a08 ^= ~a09 & a05;
			a09 ^= ~a05 & a06;
			a05 = c0;
			a06 = c1;
			c0 = a10 ^ (~a11 & a12);
			c1 = a11 ^ (~a12 & a13);
			a12 ^= ~a13 & a14;
			a13 ^= ~a14 & a10;
			a14 ^= ~a10 & a11;
			a10 = c0;
			a11 = c1;
			c0 = a15 ^ (~a16 & a17);
			c1 = a16 ^ (~a17 & a18);
			a17 ^= ~a18 & a19;
			a18 ^= ~a19 & a15;
			a19 ^= ~a15 & a16;
			a15 = c0;
			a16 = c1;
			c0 = a20 ^ (~a21 & a22);
			c1 = a21 ^ (~a22 & a23);
			a22 ^= ~a23 & a24;
			a23 ^= ~a24 & a20;
			a24 ^= ~a20 & a21;
			a20 = c0;
			a21 = c1;
			// iota
			a00 ^= KeccakRoundConstants[i];
		}
		A[0] = a00;
		A[1] = a01;
		A[2] = a02;
		A[3] = a03;
		A[4] = a04;
		A[5] = a05;
		A[6] = a06;
		A[7] = a07;
		A[8] = a08;
		A[9] = a09;
		A[10] = a10;
		A[11] = a11;
		A[12] = a12;
		A[13] = a13;
		A[14] = a14;
		A[15] = a15;
		A[16] = a16;
		A[17] = a17;
		A[18] = a18;
		A[19] = a19;
		A[20] = a20;
		A[21] = a21;
		A[22] = a22;
		A[23] = a23;
		A[24] = a24;
	}

	protected virtual ICryptoServiceProperties CryptoServiceProperties() {
		return Utils.GetDefaultProperties(this, GetDigestSize() * 8, purpose);
	}

	protected virtual byte[] GetEncodedState(byte[] encState) {
		// The serialised format carries the full dataQueue; materialise any lanes that lazy
		// packing has so far deferred so a digest saved mid-squeeze round-trips byte-identically.
		if (squeezing) {
			EnsureQueuePacked(rate >>> 3);
		}
		encState[0] = (byte)purpose.Code;
		int sOff = 1;
		for (int i = 0; i != state.Length; i++) {
			Pack.LongToBigEndian(state[i], encState, sOff);
			sOff += 8;
		}
		JavaSystem.Arraycopy(dataQueue, 0, encState, sOff, dataQueue.Length);
		sOff += dataQueue.Length;
		Pack.IntToBigEndian(rate, encState, sOff);
		sOff += 4;
		Pack.IntToBigEndian(bitsInQueue, encState, sOff);
		sOff += 4;
		Pack.IntToBigEndian(fixedOutputLength, encState, sOff);
		sOff += 4;
		encState[sOff] = squeezing ? unchecked((byte)(1)) : unchecked((byte)(0));
		return encState;
	}
}
