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
/// HC-256 is a software-efficient stream cipher created by Hongjun Wu. It
/// generates keystream from a 256-bit secret key and a 256-bit initialization
/// vector.
/// </summary>
/// <remarks>
/// <para>
/// https://www.ecrypt.eu.org/stream/p3ciphers/hc/hc256_p3.pdf
/// </para><para>
/// Its brother, HC-128, is a third phase candidate in the eStream contest.
/// The algorithm is patent-free. No attacks are known as of today (April 2007).
/// See
///
/// https://www.ecrypt.eu.org/stream/hcp3.html
/// </para>
/// </remarks>
public partial class HC256Engine : IStreamCipher {
	private int[] p = new int[1024];

	private int[] q = new int[1024];

	private int cnt = 0;

	private int Step() {
		int j = cnt & 0x3FF;
		int ret;
		if (cnt < 1024) {
			int x = p[(j - 3 & 0x3FF)];
			int y = p[(j - 1023 & 0x3FF)];
			p[j] += p[(j - 10 & 0x3FF)] + (RotateRight(x, 10) ^ RotateRight(y, 23)) + q[((x ^ y) & 0x3FF)];
			x = p[(j - 12 & 0x3FF)];
			ret = (q[x & 0xFF] + q[((x >> 8) & 0xFF) + 256] + q[((x >> 16) & 0xFF) + 512] + q[((x >> 24) & 0xFF) + 768]) ^ p[j];
		}
		else {
			int x = q[(j - 3 & 0x3FF)];
			int y = q[(j - 1023 & 0x3FF)];
			q[j] += q[(j - 10 & 0x3FF)] + (RotateRight(x, 10) ^ RotateRight(y, 23)) + p[((x ^ y) & 0x3FF)];
			x = q[(j - 12 & 0x3FF)];
			ret = (p[x & 0xFF] + p[((x >> 8) & 0xFF) + 256] + p[((x >> 16) & 0xFF) + 512] + p[((x >> 24) & 0xFF) + 768]) ^ q[j];
		}
		cnt = cnt + 1 & 0x7FF;
		return ret;
	}

	private byte[] key;

	private byte[] iv;

	private bool initialised;

	private void Init() {
		if (key.Length != 32 && key.Length != 16) {
			throw new System.ArgumentException("The key must be 128/256 bits long");
		}
		if (iv.Length < 16) {
			throw new System.ArgumentException("The IV must be at least 128 bits long");
		}
		if (key.Length != 32) {
			byte[] k = new byte[32];
			JavaSystem.Arraycopy(key, 0, k, 0, key.Length);
			JavaSystem.Arraycopy(key, 0, k, 16, key.Length);
			key = k;
		}
		if (iv.Length < 32) {
			byte[] newIV = new byte[32];
			JavaSystem.Arraycopy(iv, 0, newIV, 0, iv.Length);
			JavaSystem.Arraycopy(iv, 0, newIV, iv.Length, newIV.Length - iv.Length);
			iv = newIV;
		}
		idx = 0;
		cnt = 0;
		int[] w = new int[2560];
		for (int i = 0; i < 32; i++) {
			w[i >> 2] |= (key[i] & 0xff) << (8 * (i & 0x3));
		}
		for (int i = 0; i < 32; i++) {
			w[(i >> 2) + 8] |= (iv[i] & 0xff) << (8 * (i & 0x3));
		}
		for (int i = 16; i < 2560; i++) {
			int x = w[i - 2];
			int y = w[i - 15];
			w[i] = (RotateRight(x, 17) ^ RotateRight(x, 19) ^ (x >>> 10)) + w[i - 7] + (RotateRight(y, 7) ^ RotateRight(y, 18) ^ (y >>> 3)) + w[i - 16] + i;
		}
		JavaSystem.Arraycopy(w, 512, p, 0, 1024);
		JavaSystem.Arraycopy(w, 1536, q, 0, 1024);
		for (int i = 0; i < 4096; i++) {
			Step();
		}
		cnt = 0;
	}

	public virtual string AlgorithmName {
		get {
			return "HC-256";
		}
	}

	/// <summary>Initialise a HC-256 cipher.</summary>
	/// <param name="forEncryption">
	/// whether or not we are for encryption. Irrelevant, as
	///                      encryption and decryption are the same.
	/// </param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	///                                  inappropriate (ie. the key is not 256 bit long).
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		ICipherParameters keyParam = @params;
		if (@params is ParametersWithIV) {
			iv = ((ParametersWithIV)@params).IV;
			keyParam = ((ParametersWithIV)@params).Parameters;
		}
		else {
			iv = new byte[0];
		}
		if (keyParam is KeyParameter) {
			key = ((KeyParameter)keyParam).Key;
			Init();
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, key.Length * 8, @params, Utils.GetPurpose(forEncryption)));
		}
		else {
			throw new System.ArgumentException("Invalid parameter passed to HC256 init - " + @params.GetType().GetName());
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

	private static int RotateRight(int x, int bits) {
		return (x >>> bits) | (x << -bits);
	}
}
