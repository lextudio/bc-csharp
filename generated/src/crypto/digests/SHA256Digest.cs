namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using ISavableDigest = Org.BouncyCastle.Crypto.ISavableDigest;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>FIPS 180-2 implementation of SHA-256.</summary>
/// <remarks>
/// <code>
///         block  word  digest
/// SHA-1   512    32    160
/// SHA-256 512    32    256
/// SHA-384 1024   64    384
/// SHA-512 1024   64    512
/// </code>
/// </remarks>
public partial class Sha256Digest : GeneralDigest, ISavableDigest {
	private const int DIGEST_LENGTH = 32;

	private int H1;

	private int H2;

	private int H3;

	private int H4;

	private int H5;

	private int H6;

	private int H7;

	private int H8;

	private int[] X = new int[16];

	private int xOff;

	public static ISavableDigest NewInstance() {
		return new Sha256Digest();
	}

	public static ISavableDigest NewInstance(CryptoServicePurpose purpose) {
		return new Sha256Digest(purpose);
	}

	public static ISavableDigest NewInstance(IDigest digest) {
		if (digest is Sha256Digest) {
			return new Sha256Digest((Sha256Digest)digest);
		}
		throw new System.ArgumentException("receiver digest not available for input type " + (digest != null ? digest.GetType().GetName() : "null"));
	}

	public static ISavableDigest NewInstance(byte[] encoded) {
		return new Sha256Digest(encoded);
	}

	/// <summary>Standard constructor</summary>
	public Sha256Digest() : this(CryptoServicePurpose.Any) {
	}

	/// <summary>Standard constructor, with purpose</summary>
	public Sha256Digest(CryptoServicePurpose purpose) : base(purpose) {
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		Reset();
	}

	/// <summary>
	/// Copy constructor.  This will copy the state of the provided
	/// message digest.
	/// </summary>
	public Sha256Digest(Sha256Digest t) : base(t) {
		CopyIn(t);
	}

	/// <summary>State constructor - create a digest initialised with the state of a previous one.</summary>
	/// <param name="encodedState">the encoded state from the originating digest.</param>
	public Sha256Digest(byte[] encodedState) : base(encodedState) {
		H1 = Pack.BigEndianToInt(encodedState, 16);
		H2 = Pack.BigEndianToInt(encodedState, 20);
		H3 = Pack.BigEndianToInt(encodedState, 24);
		H4 = Pack.BigEndianToInt(encodedState, 28);
		H5 = Pack.BigEndianToInt(encodedState, 32);
		H6 = Pack.BigEndianToInt(encodedState, 36);
		H7 = Pack.BigEndianToInt(encodedState, 40);
		H8 = Pack.BigEndianToInt(encodedState, 44);
		xOff = Pack.BigEndianToInt(encodedState, 48);
		for (int i = 0; i != xOff; i++) {
			X[i] = Pack.BigEndianToInt(encodedState, 52 + (i * 4));
		}
	}

	private void CopyIn(Sha256Digest t) {
		base.CopyIn(t);
		H1 = t.H1;
		H2 = t.H2;
		H3 = t.H3;
		H4 = t.H4;
		H5 = t.H5;
		H6 = t.H6;
		H7 = t.H7;
		H8 = t.H8;
		JavaSystem.Arraycopy(t.X, 0, X, 0, t.X.Length);
		xOff = t.xOff;
	}

	public override string AlgorithmName {
		get {
			return "SHA-256";
		}
	}

	public override int GetDigestSize() {
		return DIGEST_LENGTH;
	}

	protected override void ProcessWord(byte[] @in, int inOff) {
		X[xOff] = Pack.BigEndianToInt(@in, inOff);
		if (++xOff == 16) {
			ProcessBlock();
		}
	}

	protected override void ProcessLength(long bitLength) {
		if (xOff > 14) {
			ProcessBlock();
		}
		X[14] = (int)(bitLength >>> 32);
		X[15] = (int)(bitLength & unchecked((int)0xffffffff));
	}

	public override int DoFinal(byte[] @out, int outOff) {
		Finish();
		Pack.IntToBigEndian(H1, @out, outOff);
		Pack.IntToBigEndian(H2, @out, outOff + 4);
		Pack.IntToBigEndian(H3, @out, outOff + 8);
		Pack.IntToBigEndian(H4, @out, outOff + 12);
		Pack.IntToBigEndian(H5, @out, outOff + 16);
		Pack.IntToBigEndian(H6, @out, outOff + 20);
		Pack.IntToBigEndian(H7, @out, outOff + 24);
		Pack.IntToBigEndian(H8, @out, outOff + 28);
		Reset();
		return DIGEST_LENGTH;
	}

	/// <summary>reset the chaining variables</summary>
	public override void Reset() {
		base.Reset();
		/* SHA-256 initial hash value
		 * The first 32 bits of the fractional parts of the square roots
		 * of the first eight prime numbers
		 */
		H1 = 0x6a09e667;
		H2 = unchecked((int)0xbb67ae85);
		H3 = 0x3c6ef372;
		H4 = unchecked((int)0xa54ff53a);
		H5 = 0x510e527f;
		H6 = unchecked((int)0x9b05688c);
		H7 = 0x1f83d9ab;
		H8 = 0x5be0cd19;
		xOff = 0;
		for (int i = 0; i != X.Length; i++) {
			X[i] = 0;
		}
	}

	protected override void ProcessBlock() {
		int[] X = this.X;
		// The message schedule lives in 16 rotating locals instead of a 64/80-word array: no bounds
		// checks or memory traffic for the expansion, and the array only ever holds the 16 input words.
		int x00 = X[0];
		int x01 = X[1];
		int x02 = X[2];
		int x03 = X[3];
		int x04 = X[4];
		int x05 = X[5];
		int x06 = X[6];
		int x07 = X[7];
		int x08 = X[8];
		int x09 = X[9];
		int x10 = X[10];
		int x11 = X[11];
		int x12 = X[12];
		int x13 = X[13];
		int x14 = X[14];
		int x15 = X[15];
		int a = H1;
		int b = H2;
		int c = H3;
		int d = H4;
		int e = H5;
		int f = H6;
		int g = H7;
		int h = H8;
		for (int t = 0; ; t += 16) {
			h += Sum1(e) + Ch(e, f, g) + K[t] + x00;
			d += h;
			h += Sum0(a) + Maj(a, b, c);
			g += Sum1(d) + Ch(d, e, f) + K[t + 1] + x01;
			c += g;
			g += Sum0(h) + Maj(h, a, b);
			f += Sum1(c) + Ch(c, d, e) + K[t + 2] + x02;
			b += f;
			f += Sum0(g) + Maj(g, h, a);
			e += Sum1(b) + Ch(b, c, d) + K[t + 3] + x03;
			a += e;
			e += Sum0(f) + Maj(f, g, h);
			d += Sum1(a) + Ch(a, b, c) + K[t + 4] + x04;
			h += d;
			d += Sum0(e) + Maj(e, f, g);
			c += Sum1(h) + Ch(h, a, b) + K[t + 5] + x05;
			g += c;
			c += Sum0(d) + Maj(d, e, f);
			b += Sum1(g) + Ch(g, h, a) + K[t + 6] + x06;
			f += b;
			b += Sum0(c) + Maj(c, d, e);
			a += Sum1(f) + Ch(f, g, h) + K[t + 7] + x07;
			e += a;
			a += Sum0(b) + Maj(b, c, d);
			h += Sum1(e) + Ch(e, f, g) + K[t + 8] + x08;
			d += h;
			h += Sum0(a) + Maj(a, b, c);
			g += Sum1(d) + Ch(d, e, f) + K[t + 9] + x09;
			c += g;
			g += Sum0(h) + Maj(h, a, b);
			f += Sum1(c) + Ch(c, d, e) + K[t + 10] + x10;
			b += f;
			f += Sum0(g) + Maj(g, h, a);
			e += Sum1(b) + Ch(b, c, d) + K[t + 11] + x11;
			a += e;
			e += Sum0(f) + Maj(f, g, h);
			d += Sum1(a) + Ch(a, b, c) + K[t + 12] + x12;
			h += d;
			d += Sum0(e) + Maj(e, f, g);
			c += Sum1(h) + Ch(h, a, b) + K[t + 13] + x13;
			g += c;
			c += Sum0(d) + Maj(d, e, f);
			b += Sum1(g) + Ch(g, h, a) + K[t + 14] + x14;
			f += b;
			b += Sum0(c) + Maj(c, d, e);
			a += Sum1(f) + Ch(f, g, h) + K[t + 15] + x15;
			e += a;
			a += Sum0(b) + Maj(b, c, d);
			if (t == 48) {
				break;
			}
			// W[t+16+j] = sigma1(W[t+14+j]) + W[t+9+j] + sigma0(W[t+1+j]) + W[t+j]; wrapped indices refer to
			// words already updated in this pass, which is exactly the required schedule.
			x00 += Theta1(x14) + x09 + Theta0(x01);
			x01 += Theta1(x15) + x10 + Theta0(x02);
			x02 += Theta1(x00) + x11 + Theta0(x03);
			x03 += Theta1(x01) + x12 + Theta0(x04);
			x04 += Theta1(x02) + x13 + Theta0(x05);
			x05 += Theta1(x03) + x14 + Theta0(x06);
			x06 += Theta1(x04) + x15 + Theta0(x07);
			x07 += Theta1(x05) + x00 + Theta0(x08);
			x08 += Theta1(x06) + x01 + Theta0(x09);
			x09 += Theta1(x07) + x02 + Theta0(x10);
			x10 += Theta1(x08) + x03 + Theta0(x11);
			x11 += Theta1(x09) + x04 + Theta0(x12);
			x12 += Theta1(x10) + x05 + Theta0(x13);
			x13 += Theta1(x11) + x06 + Theta0(x14);
			x14 += Theta1(x12) + x07 + Theta0(x15);
			x15 += Theta1(x13) + x08 + Theta0(x00);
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
		xOff = 0;
		for (int i = 0; i < 16; i++) {
			X[i] = 0;
		}
	}

	private static int Ch(int x, int y, int z) {
		//return (x & y) ^ (z & ~x);
		return z ^ (x & (y ^ z));
	}

	private static int Maj(int x, int y, int z) {
		//return (x & y) ^ (x & z) ^ (y & z);
		return (x & y) | (z & (x ^ y));
	}

	private static int Sum0(int x) {
		return ((x >>> 2) | (x << 30)) ^ ((x >>> 13) | (x << 19)) ^ ((x >>> 22) | (x << 10));
	}

	private static int Sum1(int x) {
		return ((x >>> 6) | (x << 26)) ^ ((x >>> 11) | (x << 21)) ^ ((x >>> 25) | (x << 7));
	}

	private static int Theta0(int x) {
		return ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
	}

	private static int Theta1(int x) {
		return ((x >>> 17) | (x << 15)) ^ ((x >>> 19) | (x << 13)) ^ (x >>> 10);
	}

	/// <summary>
	/// SHA-256 Constants (represent the first 32 bits of the fractional parts of the cube roots of the first sixty-four
	/// prime numbers)
	/// </summary>
	internal static readonly int[] K = new int[] { 0x428a2f98, 0x71374491, unchecked((int)0xb5c0fbcf), unchecked((int)0xe9b5dba5), 0x3956c25b, 0x59f111f1, unchecked((int)0x923f82a4), unchecked((int)0xab1c5ed5), unchecked((int)0xd807aa98), 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, unchecked((int)0x80deb1fe), unchecked((int)0x9bdc06a7), unchecked((int)0xc19bf174), unchecked((int)0xe49b69c1), unchecked((int)0xefbe4786), 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, unchecked((int)0x983e5152), unchecked((int)0xa831c66d), unchecked((int)0xb00327c8), unchecked((int)0xbf597fc7), unchecked((int)0xc6e00bf3), unchecked((int)0xd5a79147), 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, unchecked((int)0x81c2c92e), unchecked((int)0x92722c85), unchecked((int)0xa2bfe8a1), unchecked((int)0xa81a664b), unchecked((int)0xc24b8b70), unchecked((int)0xc76c51a3), unchecked((int)0xd192e819), unchecked((int)0xd6990624), unchecked((int)0xf40e3585), 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, unchecked((int)0x84c87814), unchecked((int)0x8cc70208), unchecked((int)0x90befffa), unchecked((int)0xa4506ceb), unchecked((int)0xbef9a3f7), unchecked((int)0xc67178f2) };

	public override IMemoable Copy() {
		return new Sha256Digest(this);
	}

	public override void Reset(IMemoable other) {
		Sha256Digest d = (Sha256Digest)other;
		CopyIn(d);
	}

	public virtual byte[] EncodedState {
		get {
			byte[] state = new byte[52 + xOff * 4 + 1];
			base.PopulateState(state);
			Pack.IntToBigEndian(H1, state, 16);
			Pack.IntToBigEndian(H2, state, 20);
			Pack.IntToBigEndian(H3, state, 24);
			Pack.IntToBigEndian(H4, state, 28);
			Pack.IntToBigEndian(H5, state, 32);
			Pack.IntToBigEndian(H6, state, 36);
			Pack.IntToBigEndian(H7, state, 40);
			Pack.IntToBigEndian(H8, state, 44);
			Pack.IntToBigEndian(xOff, state, 48);
			for (int i = 0; i != xOff; i++) {
				Pack.IntToBigEndian(X[i], state, 52 + (i * 4));
			}
			state[state.Length - 1] = (byte)purpose.Code;
			return state;
		}
	}

	protected override ICryptoServiceProperties CryptoServiceProperties() {
		return Utils.GetDefaultProperties(this, 256, purpose);
	}
}
