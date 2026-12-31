namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Base class for SHA-384 and SHA-512.</summary>
public abstract partial class LongDigest : IExtendedDigest, IMemoable, IEncodableDigest {
	private const int BYTE_LENGTH = 128;

	protected readonly CryptoServicePurpose purpose;

	private byte[] xBuf = new byte[8];

	private int xBufOff;

	private long byteCount1;

	private long byteCount2;

	protected long H1;

	protected long H2;

	protected long H3;

	protected long H4;

	protected long H5;

	protected long H6;

	protected long H7;

	protected long H8;

	private long[] W = new long[16];

	private int wOff;

	/// <summary>Constructor for variable length word</summary>
	protected LongDigest() : this(CryptoServicePurpose.Any) {
	}

	/// <summary>Constructor for variable length word</summary>
	protected LongDigest(CryptoServicePurpose purpose) {
		this.purpose = purpose;
		xBufOff = 0;
		Reset();
	}

	/// <summary>
	/// Copy constructor.  We are using copy constructors in place
	/// of the Object.clone() interface as this interface is not
	/// supported by J2ME.
	/// </summary>
	protected LongDigest(LongDigest t) {
		this.purpose = t.purpose;
		CopyIn(t);
	}

	protected virtual void CopyIn(LongDigest t) {
		JavaSystem.Arraycopy(t.xBuf, 0, xBuf, 0, t.xBuf.Length);
		xBufOff = t.xBufOff;
		byteCount1 = t.byteCount1;
		byteCount2 = t.byteCount2;
		H1 = t.H1;
		H2 = t.H2;
		H3 = t.H3;
		H4 = t.H4;
		H5 = t.H5;
		H6 = t.H6;
		H7 = t.H7;
		H8 = t.H8;
		JavaSystem.Arraycopy(t.W, 0, W, 0, t.W.Length);
		wOff = t.wOff;
	}

	protected virtual void PopulateState(byte[] state) {
		JavaSystem.Arraycopy(xBuf, 0, state, 0, xBufOff);
		Pack.IntToBigEndian(xBufOff, state, 8);
		Pack.LongToBigEndian(byteCount1, state, 12);
		Pack.LongToBigEndian(byteCount2, state, 20);
		Pack.LongToBigEndian(H1, state, 28);
		Pack.LongToBigEndian(H2, state, 36);
		Pack.LongToBigEndian(H3, state, 44);
		Pack.LongToBigEndian(H4, state, 52);
		Pack.LongToBigEndian(H5, state, 60);
		Pack.LongToBigEndian(H6, state, 68);
		Pack.LongToBigEndian(H7, state, 76);
		Pack.LongToBigEndian(H8, state, 84);
		Pack.IntToBigEndian(wOff, state, 92);
		for (int i = 0; i < wOff; i++) {
			Pack.LongToBigEndian(W[i], state, 96 + (i * 8));
		}
	}

	protected virtual void RestoreState(byte[] encodedState) {
		xBufOff = Pack.BigEndianToInt(encodedState, 8);
		JavaSystem.Arraycopy(encodedState, 0, xBuf, 0, xBufOff);
		byteCount1 = Pack.BigEndianToLong(encodedState, 12);
		byteCount2 = Pack.BigEndianToLong(encodedState, 20);
		H1 = Pack.BigEndianToLong(encodedState, 28);
		H2 = Pack.BigEndianToLong(encodedState, 36);
		H3 = Pack.BigEndianToLong(encodedState, 44);
		H4 = Pack.BigEndianToLong(encodedState, 52);
		H5 = Pack.BigEndianToLong(encodedState, 60);
		H6 = Pack.BigEndianToLong(encodedState, 68);
		H7 = Pack.BigEndianToLong(encodedState, 76);
		H8 = Pack.BigEndianToLong(encodedState, 84);
		wOff = Pack.BigEndianToInt(encodedState, 92);
		for (int i = 0; i < wOff; i++) {
			W[i] = Pack.BigEndianToLong(encodedState, 96 + (i * 8));
		}
	}

	protected virtual int EncodedStateSize {
		get {
			return 96 + (wOff * 8);
		}
	}

	public virtual void Update(byte @in) {
		xBuf[xBufOff++] = @in;
		if (xBufOff == xBuf.Length) {
			ProcessWord(xBuf, 0);
			xBufOff = 0;
		}
		byteCount1++;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		//
		// fill the current word
		//
		while ((xBufOff != 0) && (len > 0)) {
			Update(@in[inOff]);
			inOff++;
			len--;
		}
		//
		// process whole words.
		//
		while (len >= xBuf.Length) {
			ProcessWord(@in, inOff);
			inOff += xBuf.Length;
			len -= xBuf.Length;
			byteCount1 += xBuf.Length;
		}
		//
		// load in the remainder.
		//
		while (len > 0) {
			Update(@in[inOff]);
			inOff++;
			len--;
		}
	}

	public virtual void Finish() {
		AdjustByteCounts();
		long lowBitLength = byteCount1 << 3;
		long hiBitLength = byteCount2;
		//
		// add the pad bytes.
		//
		Update(unchecked((byte)(128)));
		while (xBufOff != 0) {
			Update(unchecked((byte)(0)));
		}
		ProcessLength(lowBitLength, hiBitLength);
		ProcessBlock();
	}

	public virtual void Reset() {
		byteCount1 = 0;
		byteCount2 = 0;
		xBufOff = 0;
		for (int i = 0; i < xBuf.Length; i++) {
			xBuf[i] = 0;
		}
		wOff = 0;
		for (int i = 0; i != W.Length; i++) {
			W[i] = 0;
		}
	}

	public virtual int ByteLength {
		get {
			return BYTE_LENGTH;
		}
	}

	protected virtual void ProcessWord(byte[] @in, int inOff) {
		W[wOff] = Pack.BigEndianToLong(@in, inOff);
		if (++wOff == 16) {
			ProcessBlock();
		}
	}

	/// <summary>
	/// adjust the byte counts so that byteCount2 represents the
	/// upper long (less 3 bits) word of the byte count.
	/// </summary>
	private void AdjustByteCounts() {
		if (byteCount1 > 0x1fffffffffffffffL) {
			byteCount2 += (byteCount1 >>> 61);
			byteCount1 &= 0x1fffffffffffffffL;
		}
	}

	protected virtual void ProcessLength(long lowW, long hiW) {
		if (wOff > 14) {
			ProcessBlock();
		}
		W[14] = hiW;
		W[15] = lowW;
	}

	protected virtual void ProcessBlock() {
		AdjustByteCounts();
		long[] W = this.W;
		// The message schedule lives in 16 rotating locals instead of a 64/80-word array: no bounds
		// checks or memory traffic for the expansion, and the array only ever holds the 16 input words.
		long w00 = W[0];
		long w01 = W[1];
		long w02 = W[2];
		long w03 = W[3];
		long w04 = W[4];
		long w05 = W[5];
		long w06 = W[6];
		long w07 = W[7];
		long w08 = W[8];
		long w09 = W[9];
		long w10 = W[10];
		long w11 = W[11];
		long w12 = W[12];
		long w13 = W[13];
		long w14 = W[14];
		long w15 = W[15];
		long a = H1;
		long b = H2;
		long c = H3;
		long d = H4;
		long e = H5;
		long f = H6;
		long g = H7;
		long h = H8;
		for (int t = 0; ; t += 16) {
			h += Sum1(e) + Ch(e, f, g) + K[t] + w00;
			d += h;
			h += Sum0(a) + Maj(a, b, c);
			g += Sum1(d) + Ch(d, e, f) + K[t + 1] + w01;
			c += g;
			g += Sum0(h) + Maj(h, a, b);
			f += Sum1(c) + Ch(c, d, e) + K[t + 2] + w02;
			b += f;
			f += Sum0(g) + Maj(g, h, a);
			e += Sum1(b) + Ch(b, c, d) + K[t + 3] + w03;
			a += e;
			e += Sum0(f) + Maj(f, g, h);
			d += Sum1(a) + Ch(a, b, c) + K[t + 4] + w04;
			h += d;
			d += Sum0(e) + Maj(e, f, g);
			c += Sum1(h) + Ch(h, a, b) + K[t + 5] + w05;
			g += c;
			c += Sum0(d) + Maj(d, e, f);
			b += Sum1(g) + Ch(g, h, a) + K[t + 6] + w06;
			f += b;
			b += Sum0(c) + Maj(c, d, e);
			a += Sum1(f) + Ch(f, g, h) + K[t + 7] + w07;
			e += a;
			a += Sum0(b) + Maj(b, c, d);
			h += Sum1(e) + Ch(e, f, g) + K[t + 8] + w08;
			d += h;
			h += Sum0(a) + Maj(a, b, c);
			g += Sum1(d) + Ch(d, e, f) + K[t + 9] + w09;
			c += g;
			g += Sum0(h) + Maj(h, a, b);
			f += Sum1(c) + Ch(c, d, e) + K[t + 10] + w10;
			b += f;
			f += Sum0(g) + Maj(g, h, a);
			e += Sum1(b) + Ch(b, c, d) + K[t + 11] + w11;
			a += e;
			e += Sum0(f) + Maj(f, g, h);
			d += Sum1(a) + Ch(a, b, c) + K[t + 12] + w12;
			h += d;
			d += Sum0(e) + Maj(e, f, g);
			c += Sum1(h) + Ch(h, a, b) + K[t + 13] + w13;
			g += c;
			c += Sum0(d) + Maj(d, e, f);
			b += Sum1(g) + Ch(g, h, a) + K[t + 14] + w14;
			f += b;
			b += Sum0(c) + Maj(c, d, e);
			a += Sum1(f) + Ch(f, g, h) + K[t + 15] + w15;
			e += a;
			a += Sum0(b) + Maj(b, c, d);
			if (t == 64) {
				break;
			}
			// W[t+16+j] = sigma1(W[t+14+j]) + W[t+9+j] + sigma0(W[t+1+j]) + W[t+j]; wrapped indices refer to
			// words already updated in this pass, which is exactly the required schedule.
			w00 += Sigma1(w14) + w09 + Sigma0(w01);
			w01 += Sigma1(w15) + w10 + Sigma0(w02);
			w02 += Sigma1(w00) + w11 + Sigma0(w03);
			w03 += Sigma1(w01) + w12 + Sigma0(w04);
			w04 += Sigma1(w02) + w13 + Sigma0(w05);
			w05 += Sigma1(w03) + w14 + Sigma0(w06);
			w06 += Sigma1(w04) + w15 + Sigma0(w07);
			w07 += Sigma1(w05) + w00 + Sigma0(w08);
			w08 += Sigma1(w06) + w01 + Sigma0(w09);
			w09 += Sigma1(w07) + w02 + Sigma0(w10);
			w10 += Sigma1(w08) + w03 + Sigma0(w11);
			w11 += Sigma1(w09) + w04 + Sigma0(w12);
			w12 += Sigma1(w10) + w05 + Sigma0(w13);
			w13 += Sigma1(w11) + w06 + Sigma0(w14);
			w14 += Sigma1(w12) + w07 + Sigma0(w15);
			w15 += Sigma1(w13) + w08 + Sigma0(w00);
		}
		H1 += a;
		H2 += b;
		H3 += c;
		H4 += d;
		H5 += e;
		H6 += f;
		H7 += g;
		H8 += h;
		//
		// reset the offset and clean out the word buffer.
		//
		wOff = 0;
		for (int i = 0; i < 16; i++) {
			W[i] = 0;
		}
	}

	private static long Ch(long x, long y, long z) {
		//return (x & y) ^ (z & ~x);
		return z ^ (x & (y ^ z));
	}

	private static long Maj(long x, long y, long z) {
		//return ((x & y) ^ (x & z) ^ (y & z));
		return (x & y) | (z & (x ^ y));
	}

	private static long Sum0(long x) {
		return (x << 36 | x >>> 28) ^ (x << 30 | x >>> 34) ^ (x << 25 | x >>> 39);
	}

	private static long Sum1(long x) {
		return (x << 50 | x >>> 14) ^ (x << 46 | x >>> 18) ^ (x << 23 | x >>> 41);
	}

	private static long Sigma0(long x) {
		return (x << 63 | x >>> 1) ^ (x << 56 | x >>> 8) ^ (x >>> 7);
	}

	private static long Sigma1(long x) {
		return (x << 45 | x >>> 19) ^ (x << 3 | x >>> 61) ^ (x >>> 6);
	}

	/// <summary>
	/// SHA-512 Constants (represent the first 64 bits of the fractional parts of the cube roots of the first sixty-four
	/// prime numbers)
	/// </summary>
	internal static readonly long[] K = new long[] { 0x428a2f98d728ae22L, 0x7137449123ef65cdL, unchecked((long)0xb5c0fbcfec4d3b2fUL), unchecked((long)0xe9b5dba58189dbbcUL), 0x3956c25bf348b538L, 0x59f111f1b605d019L, unchecked((long)0x923f82a4af194f9bUL), unchecked((long)0xab1c5ed5da6d8118UL), unchecked((long)0xd807aa98a3030242UL), 0x12835b0145706fbeL, 0x243185be4ee4b28cL, 0x550c7dc3d5ffb4e2L, 0x72be5d74f27b896fL, unchecked((long)0x80deb1fe3b1696b1UL), unchecked((long)0x9bdc06a725c71235UL), unchecked((long)0xc19bf174cf692694UL), unchecked((long)0xe49b69c19ef14ad2UL), unchecked((long)0xefbe4786384f25e3UL), 0x0fc19dc68b8cd5b5L, 0x240ca1cc77ac9c65L, 0x2de92c6f592b0275L, 0x4a7484aa6ea6e483L, 0x5cb0a9dcbd41fbd4L, 0x76f988da831153b5L, unchecked((long)0x983e5152ee66dfabUL), unchecked((long)0xa831c66d2db43210UL), unchecked((long)0xb00327c898fb213fUL), unchecked((long)0xbf597fc7beef0ee4UL), unchecked((long)0xc6e00bf33da88fc2UL), unchecked((long)0xd5a79147930aa725UL), 0x06ca6351e003826fL, 0x142929670a0e6e70L, 0x27b70a8546d22ffcL, 0x2e1b21385c26c926L, 0x4d2c6dfc5ac42aedL, 0x53380d139d95b3dfL, 0x650a73548baf63deL, 0x766a0abb3c77b2a8L, unchecked((long)0x81c2c92e47edaee6UL), unchecked((long)0x92722c851482353bUL), unchecked((long)0xa2bfe8a14cf10364UL), unchecked((long)0xa81a664bbc423001UL), unchecked((long)0xc24b8b70d0f89791UL), unchecked((long)0xc76c51a30654be30UL), unchecked((long)0xd192e819d6ef5218UL), unchecked((long)0xd69906245565a910UL), unchecked((long)0xf40e35855771202aUL), 0x106aa07032bbd1b8L, 0x19a4c116b8d2d0c8L, 0x1e376c085141ab53L, 0x2748774cdf8eeb99L, 0x34b0bcb5e19b48a8L, 0x391c0cb3c5c95a63L, 0x4ed8aa4ae3418acbL, 0x5b9cca4f7763e373L, 0x682e6ff3d6b2b8a3L, 0x748f82ee5defb2fcL, 0x78a5636f43172f60L, unchecked((long)0x84c87814a1f0ab72UL), unchecked((long)0x8cc702081a6439ecUL), unchecked((long)0x90befffa23631e28UL), unchecked((long)0xa4506cebde82bde9UL), unchecked((long)0xbef9a3f7b2c67915UL), unchecked((long)0xc67178f2e372532bUL), unchecked((long)0xca273eceea26619cUL), unchecked((long)0xd186b8c721c0c207UL), unchecked((long)0xeada7dd6cde0eb1eUL), unchecked((long)0xf57d4f7fee6ed178UL), 0x06f067aa72176fbaL, 0x0a637dc5a2c898a6L, 0x113f9804bef90daeL, 0x1b710b35131c471bL, 0x28db77f523047d84L, 0x32caab7b40c72493L, 0x3c9ebe0a15c9bebcL, 0x431d67c49c100d4cL, 0x4cc5d4becb3e42b6L, 0x597f299cfc657e2aL, 0x5fcb6fab3ad6faecL, 0x6c44198c4a475817L };

	protected abstract ICryptoServiceProperties CryptoServiceProperties();

	public abstract IMemoable Copy();

	public abstract void Reset(IMemoable a0);

	public abstract byte[] EncodedState { get; }

	public abstract int DoFinal(byte[] a0, int a1);

	public abstract string AlgorithmName { get; }

	public abstract int GetDigestSize();
}
