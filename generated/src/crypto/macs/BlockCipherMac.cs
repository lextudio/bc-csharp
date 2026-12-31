namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using CbcBlockCipher = Org.BouncyCastle.Crypto.Modes.CbcBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;

public partial class BlockCipherMac : IMac {
	private byte[] mac;

	private byte[] buf;

	private int bufOff;

	private IBlockCipher cipher;

	private int macSize;

	/// <summary>
	/// create a standard MAC based on a block cipher. This will produce an
	/// authentication code half the length of the block size of the cipher.
	/// </summary>
	/// <param name="cipher">the cipher to be used as the basis of the MAC generation.</param>
	/// <remarks>Deprecated. use CBCBlockCipherMac</remarks>
	public BlockCipherMac(IBlockCipher cipher) : this(cipher, (cipher.GetBlockSize() * 8) / 2) {
	}

	/// <summary>
	/// create a standard MAC based on a block cipher with the size of the
	/// MAC been given in bits.
	/// </summary>
	/// <param name="cipher">the cipher to be used as the basis of the MAC generation.</param>
	/// <param name="macSizeInBits">the size of the MAC in bits, must be a multiple of 8.</param>
	/// <remarks>
	/// <para>
	/// Note: the size of the MAC must be at least 16 bits (FIPS Publication 113),
	/// and in general should be less than the size of the block cipher as it reduces
	/// the chance of an exhaustive attack (see Handbook of Applied Cryptography).</para><para>Deprecated. use CBCBlockCipherMac</para>
	/// </remarks>
	public BlockCipherMac(IBlockCipher cipher, int macSizeInBits) {
		if ((macSizeInBits % 8) != 0) {
			throw new System.ArgumentException("MAC size must be multiple of 8");
		}
		this.cipher = new CbcBlockCipher(cipher);
		this.macSize = macSizeInBits / 8;
		mac = new byte[cipher.GetBlockSize()];
		buf = new byte[cipher.GetBlockSize()];
		bufOff = 0;
	}

	public virtual string AlgorithmName {
		get {
			return cipher.AlgorithmName;
		}
	}

	public virtual void Init(ICipherParameters @params) {
		Reset();
		cipher.Init(true, @params);
	}

	public virtual int GetMacSize() {
		return macSize;
	}

	public virtual void Update(byte @in) {
		if (bufOff == buf.Length) {
			cipher.ProcessBlock(buf, 0, mac, 0);
			bufOff = 0;
		}
		buf[bufOff++] = @in;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		if (len < 0) {
			throw new System.ArgumentException("Can't have a negative input length!");
		}
		int blockSize = cipher.GetBlockSize();
		int resultLen = 0;
		int gapLen = blockSize - bufOff;
		if (len > gapLen) {
			JavaSystem.Arraycopy(@in, inOff, buf, bufOff, gapLen);
			resultLen += cipher.ProcessBlock(buf, 0, mac, 0);
			bufOff = 0;
			len -= gapLen;
			inOff += gapLen;
			while (len > blockSize) {
				resultLen += cipher.ProcessBlock(@in, inOff, mac, 0);
				len -= blockSize;
				inOff += blockSize;
			}
		}
		JavaSystem.Arraycopy(@in, inOff, buf, bufOff, len);
		bufOff += len;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		int blockSize = cipher.GetBlockSize();
		//
		// pad with zeroes
		//
		while (bufOff < blockSize) {
			buf[bufOff] = 0;
			bufOff++;
		}
		cipher.ProcessBlock(buf, 0, mac, 0);
		JavaSystem.Arraycopy(mac, 0, @out, outOff, macSize);
		Reset();
		return macSize;
	}

	/// <summary>Reset the mac generator.</summary>
	public virtual void Reset() {
		/*
		 * clean the buffer.
		 */
		for (int i = 0; i < buf.Length; i++) {
			buf[i] = 0;
		}
		bufOff = 0;
		/*
		 * reset the underlying cipher.
		 */
		cipher.Reset();
	}
}
