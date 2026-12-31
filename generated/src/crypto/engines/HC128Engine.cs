namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// HC-128 is a software-efficient stream cipher created by Hongjun Wu. It
/// generates keystream from a 128-bit secret key and a 128-bit initialization
/// vector.
/// </summary>
/// <remarks>
/// <para>
/// https://www.ecrypt.eu.org/stream/p3ciphers/hc/hc128_p3.pdf
/// </para><para>
/// It is a third phase candidate in the eStream contest, and is patent-free.
/// No attacks are known as of today (April 2007). See
///
/// https://www.ecrypt.eu.org/stream/hcp3.html
/// </para>
/// </remarks>
public partial class HC128Engine : IStreamCipher {
	private int[] p = new int[512];

	private int[] q = new int[512];

	private int cnt = 0;

	private static int F1(int x) {
		return RotateRight(x, 7) ^ RotateRight(x, 18) ^ (x >>> 3);
	}

	private static int F2(int x) {
		return RotateRight(x, 17) ^ RotateRight(x, 19) ^ (x >>> 10);
	}

	private int G1(int x, int y, int z) {
		return (RotateRight(x, 10) ^ RotateRight(z, 23)) + RotateRight(y, 8);
	}

	private int G2(int x, int y, int z) {
		return (RotateLeft(x, 10) ^ RotateLeft(z, 23)) + RotateLeft(y, 8);
	}

	private static int RotateLeft(int x, int bits) {
		return (x << bits) | (x >>> -bits);
	}

	private static int RotateRight(int x, int bits) {
		return (x >>> bits) | (x << -bits);
	}

	private int H1(int x) {
		return q[x & 0xFF] + q[((x >> 16) & 0xFF) + 256];
	}

	private int H2(int x) {
		return p[x & 0xFF] + p[((x >> 16) & 0xFF) + 256];
	}

	private static int Mod1024(int x) {
		return x & 0x3FF;
	}

	private static int Mod512(int x) {
		return x & 0x1FF;
	}

	private static int Dim(int x, int y) {
		return Mod512(x - y);
	}

	private int Step() {
		int j = Mod512(cnt);
		int ret;
		if (cnt < 512) {
			p[j] += G1(p[Dim(j, 3)], p[Dim(j, 10)], p[Dim(j, 511)]);
			ret = H1(p[Dim(j, 12)]) ^ p[j];
		}
		else {
			q[j] += G2(q[Dim(j, 3)], q[Dim(j, 10)], q[Dim(j, 511)]);
			ret = H2(q[Dim(j, 12)]) ^ q[j];
		}
		cnt = Mod1024(cnt + 1);
		return ret;
	}

	private byte[] key;

	private byte[] iv;

	private bool initialised;

	private void Init() {
		if (key.Length != 16) {
			throw new System.ArgumentException("The key must be 128 bits long");
		}
		if (iv.Length != 16) {
			throw new System.ArgumentException("The IV must be 128 bits long");
		}
		idx = 0;
		cnt = 0;
		int[] w = new int[1280];
		for (int i = 0; i < 16; i++) {
			w[i >> 2] |= (key[i] & 0xff) << (8 * (i & 0x3));
		}
		JavaSystem.Arraycopy(w, 0, w, 4, 4);
		for (int i = 0; i < iv.Length && i < 16; i++) {
			w[(i >> 2) + 8] |= (iv[i] & 0xff) << (8 * (i & 0x3));
		}
		JavaSystem.Arraycopy(w, 8, w, 12, 4);
		for (int i = 16; i < 1280; i++) {
			w[i] = F2(w[i - 2]) + w[i - 7] + F1(w[i - 15]) + w[i - 16] + i;
		}
		JavaSystem.Arraycopy(w, 256, p, 0, 512);
		JavaSystem.Arraycopy(w, 768, q, 0, 512);
		for (int i = 0; i < 512; i++) {
			p[i] = Step();
		}
		for (int i = 0; i < 512; i++) {
			q[i] = Step();
		}
		cnt = 0;
	}

	public virtual string AlgorithmName {
		get {
			return "HC-128";
		}
	}

	/// <summary>Initialise a HC-128 cipher.</summary>
	/// <param name="forEncryption">
	/// whether or not we are for encryption. Irrelevant, as
	///                      encryption and decryption are the same.
	/// </param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	///                                  inappropriate (ie. the key is not 128 bit long).
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		ICipherParameters keyParam;
		if (@params is ParametersWithIV) {
			iv = ((ParametersWithIV)@params).IV;
			keyParam = ((ParametersWithIV)@params).Parameters;
		}
		else {
			throw new System.ArgumentException("no IV passed");
		}
		if (keyParam is KeyParameter) {
			key = ((KeyParameter)keyParam).Key;
			Init();
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 128, @params, Utils.GetPurpose(forEncryption)));
		}
		else {
			throw new System.ArgumentException("Invalid parameter passed to HC128 init - " + @params.GetType().GetName());
		}
		initialised = true;
	}

	private byte[] buf = new byte[4];

	private int idx = 0;

	private byte GetByte() {
		if (idx == 0) {
			int step = Step();
			buf[0] = (byte)(step & 0xFF);
			step >>= 8;
			buf[1] = (byte)(step & 0xFF);
			step >>= 8;
			buf[2] = (byte)(step & 0xFF);
			step >>= 8;
			buf[3] = (byte)(step & 0xFF);
		}
		byte ret = buf[idx];
		idx = idx + 1 & 0x3;
		return ret;
	}

	public virtual void ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		if (!initialised) {
			throw new System.InvalidOperationException(AlgorithmName + " not initialised");
		}
		if ((inOff + len) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + len) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		// output overlapping the input from ahead of it would overwrite input not yet read, so the input is first moved to where the output goes
		if (@in == @out && inOff < outOff && outOff - inOff < len) {
			JavaSystem.Arraycopy(@in, inOff, @out, outOff, len);
			inOff = outOff;
		}
		for (int i = 0; i < len; i++) {
			@out[outOff + i] = (byte)((sbyte)@in[inOff + i] ^ (sbyte)GetByte());
		}
	}

	public virtual void Reset() {
		Init();
	}

	public virtual byte ReturnByte(byte @in) {
		return (byte)((sbyte)@in ^ (sbyte)GetByte());
	}
}
