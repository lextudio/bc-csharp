namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IBlockCipherPadding = Org.BouncyCastle.Crypto.Paddings.IBlockCipherPadding;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/*
 * implements a Cipher-FeedBack (CFB) mode on top of a simple cipher.
 */
internal partial class MacCfbBlockCipher {
	private byte[] IV;

	private byte[] cfbV;

	private byte[] cfbOutV;

	private int blockSize;

	private IBlockCipher cipher = null;

	/*
	 * Basic constructor.
	 *
	 * @param cipher the block cipher to be used as the basis of the
	 * feedback mode.
	 * @param blockSize the block size in bits (note: a multiple of 8)
	 */
	public MacCfbBlockCipher(IBlockCipher cipher, int bitBlockSize) {
		this.cipher = cipher;
		this.blockSize = bitBlockSize / 8;
		this.IV = new byte[cipher.GetBlockSize()];
		this.cfbV = new byte[cipher.GetBlockSize()];
		this.cfbOutV = new byte[cipher.GetBlockSize()];
	}

	/*
	 * Initialise the cipher and, possibly, the initialisation vector (IV).
	 * If an IV isn't passed as part of the parameter, the IV will be all zeros.
	 * An IV which is too short is handled in FIPS compliant fashion.
	 *
	 * @param param the key and other data required by the cipher.
	 * @throws IllegalArgumentException if the params argument is
	 * inappropriate.
	 */
	public virtual void Init(ICipherParameters @params) {
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParam = (ParametersWithIV)@params;
			byte[] iv = ivParam.GetIV();
			if (iv.Length < IV.Length) {
				JavaSystem.Arraycopy(iv, 0, IV, IV.Length - iv.Length, iv.Length);
			}
			else {
				JavaSystem.Arraycopy(iv, 0, IV, 0, IV.Length);
			}
			Reset();
			cipher.Init(true, ivParam.Parameters);
		}
		else {
			Reset();
			cipher.Init(true, @params);
		}
	}

	/*
	 * return the algorithm name and mode.
	 *
	 * @return the name of the underlying algorithm followed by "/CFB"
	 * and the block size in bits.
	 */
	public virtual string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/CFB" + (blockSize * 8);
		}
	}

	/*
	 * return the block size we are operating at.
	 *
	 * @return the block size we are operating at (in bytes).
	 */
	public virtual int GetBlockSize() {
		return blockSize;
	}

	/*
	 * Process one block of input from the array in and write it to
	 * the out array.
	 *
	 * @param in the array containing the input data.
	 * @param inOff offset into the in array the data starts at.
	 * @param out the array the output data will be copied into.
	 * @param outOff the offset into the out array the output will start at.
	 * @throws DataLengthException if there isn't enough data in in, or
	 * space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 * @return the number of bytes processed and produced.
	 */
	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if ((inOff + blockSize) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + blockSize) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		cipher.ProcessBlock(cfbV, 0, cfbOutV, 0);
		//
		// XOR the cfbV with the plaintext producing the cipher text
		//
		for (int i = 0; i < blockSize; i++) {
			@out[outOff + i] = (byte)((sbyte)cfbOutV[i] ^ (sbyte)@in[inOff + i]);
		}
		//
		// change over the input block.
		//
		JavaSystem.Arraycopy(cfbV, blockSize, cfbV, 0, cfbV.Length - blockSize);
		JavaSystem.Arraycopy(@out, outOff, cfbV, cfbV.Length - blockSize, blockSize);
		return blockSize;
	}

	/*
	 * reset the chaining vector back to the IV and reset the underlying
	 * cipher.
	 */
	public virtual void Reset() {
		JavaSystem.Arraycopy(IV, 0, cfbV, 0, IV.Length);
		cipher.Reset();
	}

	internal virtual void GetMacBlock(byte[] mac) {
		cipher.ProcessBlock(cfbV, 0, mac, 0);
	}
}

public partial class CfbBlockCipherMac : IMac {
	private byte[] mac;

	private byte[] buf;

	private int bufOff;

	private MacCfbBlockCipher cipher;

	private IBlockCipherPadding padding = null;

	private int macSize;

	/*
	 * create a standard MAC based on a CFB block cipher. This will produce an
	 * authentication code half the length of the block size of the cipher, with
	 * the CFB mode set to 8 bits.
	 *
	 * @param cipher the cipher to be used as the basis of the MAC generation.
	 */
	public CfbBlockCipherMac(IBlockCipher cipher) : this(cipher, 8, (cipher.GetBlockSize() * 8) / 2, null) {
	}

	/*
	 * create a standard MAC based on a CFB block cipher. This will produce an
	 * authentication code half the length of the block size of the cipher, with
	 * the CFB mode set to 8 bits.
	 *
	 * @param cipher the cipher to be used as the basis of the MAC generation.
	 * @param padding the padding to be used.
	 */
	public CfbBlockCipherMac(IBlockCipher cipher, IBlockCipherPadding padding) : this(cipher, 8, (cipher.GetBlockSize() * 8) / 2, padding) {
	}

	/*
	 * create a standard MAC based on a block cipher with the size of the
	 * MAC been given in bits. This class uses CFB mode as the basis for the
	 * MAC generation.
	 * <p>
	 * Note: the size of the MAC must be at least 24 bits (FIPS Publication 81),
	 * or 16 bits if being used as a data authenticator (FIPS Publication 113),
	 * and in general should be less than the size of the block cipher as it reduces
	 * the chance of an exhaustive attack (see Handbook of Applied Cryptography).
	 *
	 * @param cipher the cipher to be used as the basis of the MAC generation.
	 * @param cfbBitSize the size of an output block produced by the CFB mode.
	 * @param macSizeInBits the size of the MAC in bits, must be a multiple of 8.
	 */
	public CfbBlockCipherMac(IBlockCipher cipher, int cfbBitSize, int macSizeInBits) : this(cipher, cfbBitSize, macSizeInBits, null) {
	}

	/*
	 * create a standard MAC based on a block cipher with the size of the
	 * MAC been given in bits. This class uses CFB mode as the basis for the
	 * MAC generation.
	 * <p>
	 * Note: the size of the MAC must be at least 24 bits (FIPS Publication 81),
	 * or 16 bits if being used as a data authenticator (FIPS Publication 113),
	 * and in general should be less than the size of the block cipher as it reduces
	 * the chance of an exhaustive attack (see Handbook of Applied Cryptography).
	 *
	 * @param cipher the cipher to be used as the basis of the MAC generation.
	 * @param cfbBitSize the size of an output block produced by the CFB mode.
	 * @param macSizeInBits the size of the MAC in bits, must be a multiple of 8.
	 * @param padding a padding to be used.
	 */
	public CfbBlockCipherMac(IBlockCipher cipher, int cfbBitSize, int macSizeInBits, IBlockCipherPadding padding) {
		if ((macSizeInBits % 8) != 0) {
			throw new System.ArgumentException("MAC size must be multiple of 8");
		}
		mac = new byte[cipher.GetBlockSize()];
		this.cipher = new MacCfbBlockCipher(cipher, cfbBitSize);
		this.padding = padding;
		this.macSize = macSizeInBits / 8;
		buf = new byte[this.cipher.GetBlockSize()];
		bufOff = 0;
	}

	public virtual string AlgorithmName {
		get {
			return cipher.AlgorithmName;
		}
	}

	public virtual void Init(ICipherParameters @params) {
		Reset();
		cipher.Init(@params);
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
		if (this.padding == null) {
			while (bufOff < blockSize) {
				buf[bufOff] = 0;
				bufOff++;
			}
		}
		else {
			padding.AddPadding(buf, bufOff);
		}
		cipher.ProcessBlock(buf, 0, mac, 0);
		cipher.GetMacBlock(mac);
		JavaSystem.Arraycopy(mac, 0, @out, outOff, macSize);
		Reset();
		return macSize;
	}

	/*
	 * Reset the mac generator.
	 */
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
