namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Gost28147Engine = Org.BouncyCastle.Crypto.Engines.Gost28147Engine;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithSBox = Org.BouncyCastle.Crypto.Parameters.ParametersWithSBox;

/// <summary>implementation of GOST R 34.11-94</summary>
public partial class Gost3411Digest : IExtendedDigest, IMemoable {
	private const int DIGEST_LENGTH = 32;

	private readonly CryptoServicePurpose purpose;

	private byte[] H = new byte[32];

	private byte[] L = new byte[32];

	private byte[] M = new byte[32];

	private byte[] Sum = new byte[32];

	private byte[][] C = Arrays.New<byte>(4, 32);

	private byte[] xBuf = new byte[32];

	private int xBufOff;

	private long byteCount;

	private IBlockCipher cipher = new Gost28147Engine();

	private byte[] sBox;

	/// <summary>Standard constructor</summary>
	public Gost3411Digest() : this(CryptoServicePurpose.Any) {
	}

	public Gost3411Digest(CryptoServicePurpose purpose) {
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		sBox = Gost28147Engine.GetSBox("D-A");
		cipher.Init(true, new ParametersWithSBox(null, sBox));
		Reset();
	}

	/// <summary>Constructor to allow use of a particular sbox with GOST28147</summary>
	/// <seealso cref="Gost28147Engine.GetSBox"/>
	public Gost3411Digest(byte[] sBoxParam) : this(sBoxParam, CryptoServicePurpose.Any) {
	}

	/// <summary>Constructor to allow use of a particular sbox with GOST28147</summary>
	/// <seealso cref="Gost28147Engine.GetSBox"/>
	public Gost3411Digest(byte[] sBoxParam, CryptoServicePurpose purpose) {
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		sBox = global::Org.BouncyCastle.Utilities.Arrays.Clone(sBoxParam);
		cipher.Init(true, new ParametersWithSBox(null, sBox));
		Reset();
	}

	/// <summary>
	/// Copy constructor.  This will copy the state of the provided
	/// message digest.
	/// </summary>
	public Gost3411Digest(Gost3411Digest t) {
		this.purpose = t.purpose;
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		Reset(t);
	}

	public virtual string AlgorithmName {
		get {
			return "GOST3411";
		}
	}

	public virtual int GetDigestSize() {
		return DIGEST_LENGTH;
	}

	public virtual void Update(byte @in) {
		xBuf[xBufOff++] = @in;
		if (xBufOff == xBuf.Length) {
			SumByteArray(xBuf);
			// calc sum M
			ProcessBlock(xBuf, 0);
			xBufOff = 0;
		}
		byteCount++;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		while ((xBufOff != 0) && (len > 0)) {
			Update(@in[inOff]);
			inOff++;
			len--;
		}
		while (len >= xBuf.Length) {
			JavaSystem.Arraycopy(@in, inOff, xBuf, 0, xBuf.Length);
			SumByteArray(xBuf);
			// calc sum M
			ProcessBlock(xBuf, 0);
			inOff += xBuf.Length;
			len -= xBuf.Length;
			byteCount += xBuf.Length;
		}
		// load in the remainder.
		while (len > 0) {
			Update(@in[inOff]);
			inOff++;
			len--;
		}
	}

	// (i + 1 + 4(k - 1)) = 8i + k      i = 0-3, k = 1-8
	private byte[] K = new byte[32];

	private byte[] P(byte[] @in) {
		for (int k = 0; k < 8; k++) {
			K[4 * k] = @in[k];
			K[1 + 4 * k] = @in[8 + k];
			K[2 + 4 * k] = @in[16 + k];
			K[3 + 4 * k] = @in[24 + k];
		}
		return K;
	}

	//A (x) = (x0 ^ x1) || x3 || x2 || x1
	internal byte[] a = new byte[8];

	private byte[] A(byte[] @in) {
		for (int j = 0; j < 8; j++) {
			a[j] = (byte)((sbyte)@in[j] ^ (sbyte)@in[j + 8]);
		}
		JavaSystem.Arraycopy(@in, 8, @in, 0, 24);
		JavaSystem.Arraycopy(a, 0, @in, 24, 8);
		return @in;
	}

	//Encrypt function, ECB mode
	private void E(byte[] key, byte[] s, int sOff, byte[] @in, int inOff) {
		cipher.Init(true, new KeyParameter(key));
		cipher.ProcessBlock(@in, inOff, s, sOff);
	}

	// (in:) n16||..||n1 ==> (out:) n1^n2^n3^n4^n13^n16||n16||..||n2
	internal short[] wS = new short[16];

	internal short[] w_S = new short[16];

	private void Fw(byte[] @in) {
		CpyBytesToShort(@in, wS);
		w_S[15] = (short)(wS[0] ^ wS[1] ^ wS[2] ^ wS[3] ^ wS[12] ^ wS[15]);
		JavaSystem.Arraycopy(wS, 1, w_S, 0, 15);
		CpyShortToBytes(w_S, @in);
	}

	// block processing
	internal byte[] S = new byte[32];

	internal byte[] U = new byte[32];

	internal byte[] V = new byte[32];

	internal byte[] W = new byte[32];

	protected virtual void ProcessBlock(byte[] @in, int inOff) {
		JavaSystem.Arraycopy(@in, inOff, M, 0, 32);
		//key step 1
		// H = h3 || h2 || h1 || h0
		// S = s3 || s2 || s1 || s0
		JavaSystem.Arraycopy(H, 0, U, 0, 32);
		JavaSystem.Arraycopy(M, 0, V, 0, 32);
		for (int j = 0; j < 32; j++) {
			W[j] = (byte)((sbyte)U[j] ^ (sbyte)V[j]);
		}
		// Encrypt gost28147-ECB
		E(P(W), S, 0, H, 0);
		// s0 = EK0 [h0]
		//keys step 2,3,4
		for (int i = 1; i < 4; i++) {
			byte[] tmpA = A(U);
			for (int j = 0; j < 32; j++) {
				U[j] = (byte)((sbyte)tmpA[j] ^ (sbyte)C[i][j]);
			}
			V = A(A(V));
			for (int j = 0; j < 32; j++) {
				W[j] = (byte)((sbyte)U[j] ^ (sbyte)V[j]);
			}
			// Encrypt gost28147-ECB
			E(P(W), S, i * 8, H, i * 8);
			// si = EKi [hi]
		}
		// x(M, H) = y61(H^y(M^y12(S)))
		for (int n = 0; n < 12; n++) {
			Fw(S);
		}
		for (int n = 0; n < 32; n++) {
			S[n] = (byte)((sbyte)S[n] ^ (sbyte)M[n]);
		}
		Fw(S);
		for (int n = 0; n < 32; n++) {
			S[n] = (byte)((sbyte)H[n] ^ (sbyte)S[n]);
		}
		for (int n = 0; n < 61; n++) {
			Fw(S);
		}
		JavaSystem.Arraycopy(S, 0, H, 0, H.Length);
	}

	private void Finish() {
		Pack.LongToLittleEndian(byteCount * 8, L, 0);
		// get length into L (byteCount * 8 = bitCount)
		while (xBufOff != 0) {
			Update(unchecked((byte)(0)));
		}
		ProcessBlock(L, 0);
		ProcessBlock(Sum, 0);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		Finish();
		JavaSystem.Arraycopy(H, 0, @out, outOff, H.Length);
		Reset();
		return DIGEST_LENGTH;
	}

	/// <summary>reset the chaining variables to the IV values.</summary>
	private static readonly byte[] C2 = new byte[] { 0x00, unchecked((byte)(0xFF)), 0x00, unchecked((byte)(0xFF)), 0x00, unchecked((byte)(0xFF)), 0x00, unchecked((byte)(0xFF)), unchecked((byte)(0xFF)), 0x00, unchecked((byte)(0xFF)), 0x00, unchecked((byte)(0xFF)), 0x00, unchecked((byte)(0xFF)), 0x00, 0x00, unchecked((byte)(0xFF)), unchecked((byte)(0xFF)), 0x00, unchecked((byte)(0xFF)), 0x00, 0x00, unchecked((byte)(0xFF)), unchecked((byte)(0xFF)), 0x00, 0x00, 0x00, unchecked((byte)(0xFF)), unchecked((byte)(0xFF)), 0x00, unchecked((byte)(0xFF)) };

	public virtual void Reset() {
		byteCount = 0;
		xBufOff = 0;
		for (int i = 0; i < H.Length; i++) {
			H[i] = 0;
			// start vector H
		}
		for (int i = 0; i < L.Length; i++) {
			L[i] = 0;
		}
		for (int i = 0; i < M.Length; i++) {
			M[i] = 0;
		}
		for (int i = 0; i < C[1].Length; i++) {
			C[1][i] = 0;
			// real index C = +1 because index array with 0.
		}
		for (int i = 0; i < C[3].Length; i++) {
			C[3][i] = 0;
		}
		for (int i = 0; i < Sum.Length; i++) {
			Sum[i] = 0;
		}
		for (int i = 0; i < xBuf.Length; i++) {
			xBuf[i] = 0;
		}
		JavaSystem.Arraycopy(C2, 0, C[2], 0, C2.Length);
	}

	//  256 bitsblock modul -> (Sum + a mod (2^256))
	private void SumByteArray(byte[] @in) {
		int carry = 0;
		for (int i = 0; i != Sum.Length; i++) {
			int sum = (Sum[i] & 0xff) + (@in[i] & 0xff) + carry;
			Sum[i] = (byte)sum;
			carry = sum >>> 8;
		}
	}

	private void CpyBytesToShort(byte[] S, short[] wS) {
		for (int i = 0; i < S.Length / 2; i++) {
			wS[i] = (short)((((sbyte)S[i * 2 + 1] << 8) & 0xFF00) | (S[i * 2] & 0xFF));
		}
	}

	private void CpyShortToBytes(short[] wS, byte[] S) {
		for (int i = 0; i < S.Length / 2; i++) {
			S[i * 2 + 1] = (byte)(wS[i] >> 8);
			S[i * 2] = (byte)wS[i];
		}
	}

	public virtual int ByteLength {
		get {
			return 32;
		}
	}

	public virtual IMemoable Copy() {
		return new Gost3411Digest(this);
	}

	public virtual void Reset(IMemoable other) {
		Gost3411Digest t = (Gost3411Digest)other;
		this.sBox = t.sBox;
		cipher.Init(true, new ParametersWithSBox(null, sBox));
		Reset();
		JavaSystem.Arraycopy(t.H, 0, this.H, 0, t.H.Length);
		JavaSystem.Arraycopy(t.L, 0, this.L, 0, t.L.Length);
		JavaSystem.Arraycopy(t.M, 0, this.M, 0, t.M.Length);
		JavaSystem.Arraycopy(t.Sum, 0, this.Sum, 0, t.Sum.Length);
		JavaSystem.Arraycopy(t.C[1], 0, this.C[1], 0, t.C[1].Length);
		JavaSystem.Arraycopy(t.C[2], 0, this.C[2], 0, t.C[2].Length);
		JavaSystem.Arraycopy(t.C[3], 0, this.C[3], 0, t.C[3].Length);
		JavaSystem.Arraycopy(t.xBuf, 0, this.xBuf, 0, t.xBuf.Length);
		this.xBufOff = t.xBufOff;
		this.byteCount = t.byteCount;
	}

	protected virtual ICryptoServiceProperties CryptoServiceProperties() {
		return Utils.GetDefaultProperties(this, 256, purpose);
	}
}
