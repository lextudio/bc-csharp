namespace Org.BouncyCastle.Crypto.Fpe;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using FpeParameters = Org.BouncyCastle.Crypto.Parameters.FpeParameters;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Base class for format-preserving encryption.</summary>
public abstract partial class FpeEngine {
	protected readonly IBlockCipher baseCipher;

	protected bool forEncryption;

	protected FpeParameters fpeParameters;

	protected FpeEngine(IBlockCipher baseCipher) {
		this.baseCipher = baseCipher;
	}

	/// <summary>Process length bytes from inBuf, writing the output to outBuf.</summary>
	/// <param name="inBuf">input data.</param>
	/// <param name="inOff">offset in input data to start at.</param>
	/// <param name="length">number of bytes to process.</param>
	/// <param name="outBuf">destination buffer.</param>
	/// <param name="outOff">offset to start writing at in destination buffer.</param>
	/// <returns>number of bytes output.</returns>
	public virtual int ProcessBlock(byte[] inBuf, int inOff, int length, byte[] outBuf, int outOff) {
		if (fpeParameters == null) {
			throw new System.InvalidOperationException("FPE engine not initialized");
		}
		if (length < 0) {
			throw new System.ArgumentException("input length cannot be negative");
		}
		if (inBuf == null || outBuf == null) {
			throw new System.ArgumentNullException(null, "buffer value is null");
		}
		if (inBuf.Length < inOff + length) {
			throw new DataLengthException("input buffer too short");
		}
		if (outBuf.Length < outOff + length) {
			throw new OutputLengthException("output buffer too short");
		}
		if (forEncryption) {
			return EncryptBlock(inBuf, inOff, length, outBuf, outOff);
		}
		else {
			return DecryptBlock(inBuf, inOff, length, outBuf, outOff);
		}
	}

	protected static short[] ToShortArray(byte[] buf) {
		if ((buf.Length & 1) != 0) {
			throw new System.ArgumentException("data must be an even number of bytes for a wide radix");
		}
		short[] rv = new short[buf.Length / 2];
		for (int i = 0; i != rv.Length; i++) {
			rv[i] = Pack.BigEndianToShort(buf, i * 2);
		}
		return rv;
	}

	protected static byte[] ToByteArray(short[] buf) {
		byte[] rv = new byte[buf.Length * 2];
		for (int i = 0; i != buf.Length; i++) {
			Pack.ShortToBigEndian(buf[i], rv, i * 2);
		}
		return rv;
	}

	/// <summary>Initialize the FPE engine for encryption/decryption.</summary>
	/// <param name="forEncryption">true if initialising for encryption, false otherwise.</param>
	/// <param name="parameters">the key and other parameters to use to set the engine up.</param>
	public abstract void Init(bool forEncryption, ICipherParameters parameters);

	/// <summary>Return the name of the algorithm the cipher implements.</summary>
	/// <value>the name of the algorithm the cipher implements.</value>
	public abstract string AlgorithmName { get; }

	protected abstract int EncryptBlock(byte[] inBuf, int inOff, int length, byte[] outBuf, int outOff);

	protected abstract int DecryptBlock(byte[] inBuf, int inOff, int length, byte[] outBuf, int outOff);
}
