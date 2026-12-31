namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/// <summary>An XTEA engine.</summary>
public partial class XteaEngine : IBlockCipher {
	private const int rounds = 32;

	private const int block_size = 8;

	private const int delta = unchecked((int)0x9E3779B9);

	/*
	 * the expanded key array of 4 subkeys
	 */
	private int[] _S = new int[4];

	private int[] _sum0 = new int[32];

	private int[] _sum1 = new int[32];

	private bool _initialised;

	private bool _forEncryption;

	/// <summary>
	/// Create an instance of the TEA encryption algorithm
	/// and set some defaults
	/// </summary>
	public XteaEngine() {
		_initialised = false;
	}

	public virtual string AlgorithmName {
		get {
			return "XTEA";
		}
	}

	public virtual int GetBlockSize() {
		return block_size;
	}

	/// <summary>initialise</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (!(@params is KeyParameter)) {
			throw new System.ArgumentException("invalid parameter passed to TEA init - " + @params.GetType().GetName());
		}
		_forEncryption = forEncryption;
		_initialised = true;
		KeyParameter p = (KeyParameter)@params;
		SetKey(p.Key);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 128, @params, Utils.GetPurpose(forEncryption)));
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (!_initialised) {
			throw new System.InvalidOperationException(AlgorithmName + " not initialised");
		}
		if ((inOff + block_size) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + block_size) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		return (_forEncryption) ? EncryptBlock(@in, inOff, @out, outOff) : DecryptBlock(@in, inOff, @out, outOff);
	}

	public virtual void Reset() {
	}

	/// <summary>Re-key the cipher.</summary>
	/// <param name="key">the key to be used</param>
	private void SetKey(byte[] key) {
		if (key.Length != 16) {
			throw new System.ArgumentException("Key size must be 128 bits.");
		}
		int i;
		int j;
		for (i = j = 0; i < 4; i++, j += 4) {
			_S[i] = BytesToInt(key, j);
		}
		for (i = j = 0; i < rounds; i++) {
			_sum0[i] = (j + _S[j & 3]);
			j += delta;
			_sum1[i] = (j + _S[j >>> 11 & 3]);
		}
	}

	private int EncryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		// Pack bytes into integers
		int v0 = BytesToInt(@in, inOff);
		int v1 = BytesToInt(@in, inOff + 4);
		for (int i = 0; i < rounds; i++) {
			v0 += ((v1 << 4 ^ v1 >>> 5) + v1) ^ _sum0[i];
			v1 += ((v0 << 4 ^ v0 >>> 5) + v0) ^ _sum1[i];
		}
		UnpackInt(v0, @out, outOff);
		UnpackInt(v1, @out, outOff + 4);
		return block_size;
	}

	private int DecryptBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		// Pack bytes into integers
		int v0 = BytesToInt(@in, inOff);
		int v1 = BytesToInt(@in, inOff + 4);
		for (int i = rounds - 1; i >= 0; i--) {
			v1 -= ((v0 << 4 ^ v0 >>> 5) + v0) ^ _sum1[i];
			v0 -= ((v1 << 4 ^ v1 >>> 5) + v1) ^ _sum0[i];
		}
		UnpackInt(v0, @out, outOff);
		UnpackInt(v1, @out, outOff + 4);
		return block_size;
	}

	private int BytesToInt(byte[] @in, int inOff) {
		return ((sbyte)(@in[inOff++]) << 24) | ((@in[inOff++] & 255) << 16) | ((@in[inOff++] & 255) << 8) | ((@in[inOff] & 255));
	}

	private void UnpackInt(int v, byte[] @out, int outOff) {
		@out[outOff++] = (byte)(v >>> 24);
		@out[outOff++] = (byte)(v >>> 16);
		@out[outOff++] = (byte)(v >>> 8);
		@out[outOff] = (byte)v;
	}
}
