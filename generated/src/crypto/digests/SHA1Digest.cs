namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using BitsOfSecurityConstraint = Org.BouncyCastle.Crypto.Constraints.BitsOfSecurityConstraint;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// implementation of SHA-1 as outlined in "Handbook of Applied Cryptography", pages 346 - 349.
///
/// It is interesting to ponder why the, apart from the extra IV, the other difference here from MD5
/// is the "endianness" of the word processing!
/// </summary>
/// <remarks>
/// Note: SHA-1 is deprecated for all uses (NIST IR 8547, Table 8, footnote 4) and a
/// <see cref="BitsOfSecurityConstraint"/> of 128 refuses it.
/// </remarks>
public partial class Sha1Digest : GeneralDigest, IEncodableDigest {
	private const int DIGEST_LENGTH = 20;

	private int H1;

	private int H2;

	private int H3;

	private int H4;

	private int H5;

	private int[] X = new int[80];

	private int xOff;

	/// <summary>Standard constructor</summary>
	public Sha1Digest() : this(CryptoServicePurpose.Any) {
	}

	/// <summary>Standard constructor, with Purpose</summary>
	public Sha1Digest(CryptoServicePurpose purpose) : base(purpose) {
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		Reset();
	}

	/// <summary>
	/// Copy constructor.  This will copy the state of the provided
	/// message digest.
	/// </summary>
	public Sha1Digest(Sha1Digest t) : base(t) {
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		CopyIn(t);
	}

	/// <summary>State constructor - create a digest initialised with the state of a previous one.</summary>
	/// <param name="encodedState">the encoded state from the originating digest.</param>
	public Sha1Digest(byte[] encodedState) : base(encodedState) {
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		H1 = Pack.BigEndianToInt(encodedState, 16);
		H2 = Pack.BigEndianToInt(encodedState, 20);
		H3 = Pack.BigEndianToInt(encodedState, 24);
		H4 = Pack.BigEndianToInt(encodedState, 28);
		H5 = Pack.BigEndianToInt(encodedState, 32);
		xOff = Pack.BigEndianToInt(encodedState, 36);
		for (int i = 0; i != xOff; i++) {
			X[i] = Pack.BigEndianToInt(encodedState, 40 + (i * 4));
		}
	}

	private void CopyIn(Sha1Digest t) {
		H1 = t.H1;
		H2 = t.H2;
		H3 = t.H3;
		H4 = t.H4;
		H5 = t.H5;
		JavaSystem.Arraycopy(t.X, 0, X, 0, t.X.Length);
		xOff = t.xOff;
	}

	public override string AlgorithmName {
		get {
			return "SHA-1";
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
		X[15] = (int)bitLength;
	}

	public override int DoFinal(byte[] @out, int outOff) {
		Finish();
		Pack.IntToBigEndian(H1, @out, outOff);
		Pack.IntToBigEndian(H2, @out, outOff + 4);
		Pack.IntToBigEndian(H3, @out, outOff + 8);
		Pack.IntToBigEndian(H4, @out, outOff + 12);
		Pack.IntToBigEndian(H5, @out, outOff + 16);
		Reset();
		return DIGEST_LENGTH;
	}

	/// <summary>reset the chaining variables</summary>
	public override void Reset() {
		base.Reset();
		H1 = 0x67452301;
		H2 = unchecked((int)0xefcdab89);
		H3 = unchecked((int)0x98badcfe);
		H4 = 0x10325476;
		H5 = unchecked((int)0xc3d2e1f0);
		xOff = 0;
		for (int i = 0; i != X.Length; i++) {
			X[i] = 0;
		}
	}

	//
	// Additive constants
	//
	private const int Y1 = 0x5a827999;

	private const int Y2 = 0x6ed9eba1;

	private const int Y3 = unchecked((int)0x8f1bbcdc);

	private const int Y4 = unchecked((int)0xca62c1d6);

	private int F(int u, int v, int w) {
		return ((u & v) | ((~u) & w));
	}

	private int H(int u, int v, int w) {
		return (u ^ v ^ w);
	}

	private int G(int u, int v, int w) {
		return ((u & v) | (u & w) | (v & w));
	}

	protected override void ProcessBlock() {
		//
		// expand 16 word block into 80 word block.
		//
		for (int i = 16; i < 80; i++) {
			int t = X[i - 3] ^ X[i - 8] ^ X[i - 14] ^ X[i - 16];
			X[i] = t << 1 | t >>> 31;
		}
		//
		// set up working variables.
		//
		int A = H1;
		int B = H2;
		int C = H3;
		int D = H4;
		int E = H5;
		//
		// round 1
		//
		int idx = 0;
		for (int j = 0; j < 4; j++) {
			// E = rotateLeft(A, 5) + f(B, C, D) + E + X[idx++] + Y1
			// B = rotateLeft(B, 30)
			E += (A << 5 | A >>> 27) + F(B, C, D) + X[idx++] + Y1;
			B = B << 30 | B >>> 2;
			D += (E << 5 | E >>> 27) + F(A, B, C) + X[idx++] + Y1;
			A = A << 30 | A >>> 2;
			C += (D << 5 | D >>> 27) + F(E, A, B) + X[idx++] + Y1;
			E = E << 30 | E >>> 2;
			B += (C << 5 | C >>> 27) + F(D, E, A) + X[idx++] + Y1;
			D = D << 30 | D >>> 2;
			A += (B << 5 | B >>> 27) + F(C, D, E) + X[idx++] + Y1;
			C = C << 30 | C >>> 2;
		}
		//
		// round 2
		//
		for (int j = 0; j < 4; j++) {
			// E = rotateLeft(A, 5) + h(B, C, D) + E + X[idx++] + Y2
			// B = rotateLeft(B, 30)
			E += (A << 5 | A >>> 27) + H(B, C, D) + X[idx++] + Y2;
			B = B << 30 | B >>> 2;
			D += (E << 5 | E >>> 27) + H(A, B, C) + X[idx++] + Y2;
			A = A << 30 | A >>> 2;
			C += (D << 5 | D >>> 27) + H(E, A, B) + X[idx++] + Y2;
			E = E << 30 | E >>> 2;
			B += (C << 5 | C >>> 27) + H(D, E, A) + X[idx++] + Y2;
			D = D << 30 | D >>> 2;
			A += (B << 5 | B >>> 27) + H(C, D, E) + X[idx++] + Y2;
			C = C << 30 | C >>> 2;
		}
		//
		// round 3
		//
		for (int j = 0; j < 4; j++) {
			// E = rotateLeft(A, 5) + g(B, C, D) + E + X[idx++] + Y3
			// B = rotateLeft(B, 30)
			E += (A << 5 | A >>> 27) + G(B, C, D) + X[idx++] + Y3;
			B = B << 30 | B >>> 2;
			D += (E << 5 | E >>> 27) + G(A, B, C) + X[idx++] + Y3;
			A = A << 30 | A >>> 2;
			C += (D << 5 | D >>> 27) + G(E, A, B) + X[idx++] + Y3;
			E = E << 30 | E >>> 2;
			B += (C << 5 | C >>> 27) + G(D, E, A) + X[idx++] + Y3;
			D = D << 30 | D >>> 2;
			A += (B << 5 | B >>> 27) + G(C, D, E) + X[idx++] + Y3;
			C = C << 30 | C >>> 2;
		}
		//
		// round 4
		//
		for (int j = 0; j <= 3; j++) {
			// E = rotateLeft(A, 5) + h(B, C, D) + E + X[idx++] + Y4
			// B = rotateLeft(B, 30)
			E += (A << 5 | A >>> 27) + H(B, C, D) + X[idx++] + Y4;
			B = B << 30 | B >>> 2;
			D += (E << 5 | E >>> 27) + H(A, B, C) + X[idx++] + Y4;
			A = A << 30 | A >>> 2;
			C += (D << 5 | D >>> 27) + H(E, A, B) + X[idx++] + Y4;
			E = E << 30 | E >>> 2;
			B += (C << 5 | C >>> 27) + H(D, E, A) + X[idx++] + Y4;
			D = D << 30 | D >>> 2;
			A += (B << 5 | B >>> 27) + H(C, D, E) + X[idx++] + Y4;
			C = C << 30 | C >>> 2;
		}
		H1 += A;
		H2 += B;
		H3 += C;
		H4 += D;
		H5 += E;
		//
		// reset start of the buffer.
		//
		xOff = 0;
		for (int i = 0; i < 16; i++) {
			X[i] = 0;
		}
	}

	public override IMemoable Copy() {
		return new Sha1Digest(this);
	}

	public override void Reset(IMemoable other) {
		Sha1Digest d = (Sha1Digest)other;
		base.CopyIn(d);
		CopyIn(d);
	}

	public virtual byte[] EncodedState {
		get {
			byte[] state = new byte[40 + xOff * 4 + 1];
			base.PopulateState(state);
			Pack.IntToBigEndian(H1, state, 16);
			Pack.IntToBigEndian(H2, state, 20);
			Pack.IntToBigEndian(H3, state, 24);
			Pack.IntToBigEndian(H4, state, 28);
			Pack.IntToBigEndian(H5, state, 32);
			Pack.IntToBigEndian(xOff, state, 36);
			for (int i = 0; i != xOff; i++) {
				Pack.IntToBigEndian(X[i], state, 40 + (i * 4));
			}
			state[state.Length - 1] = (byte)purpose.Code;
			return state;
		}
	}

	protected override ICryptoServiceProperties CryptoServiceProperties() {
		return Utils.GetDefaultProperties(this, 128, purpose);
	}
}
