namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using CbcBlockCipher = Org.BouncyCastle.Crypto.Modes.CbcBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using ISO7816d4Padding = Org.BouncyCastle.Crypto.Paddings.ISO7816d4Padding;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>CMAC - as specified at www.nuee.nagoya-u.ac.jp/labs/tiwata/omac/omac.html</summary>
/// <remarks>
/// <para>
/// CMAC is analogous to OMAC1 - see also en.wikipedia.org/wiki/CMAC
/// </para><para>
/// CMAC is a NIST recomendation - see
/// csrc.nist.gov/CryptoToolkit/modes/800-38_Series_Publications/SP800-38B.pdf
/// </para><para>
/// CMAC/OMAC1 is a blockcipher-based message authentication code designed and
/// analyzed by Tetsu Iwata and Kaoru Kurosawa.
/// </para><para>
/// CMAC/OMAC1 is a simple variant of the CBC MAC (Cipher Block Chaining Message
/// Authentication Code). OMAC stands for One-Key CBC MAC.
/// </para><para>
/// It supports 128- or 64-bits block ciphers, with any key size, and returns
/// a MAC with dimension less or equal to the block size of the underlying
/// cipher.
/// </para>
/// </remarks>
public partial class CMac : IMac {
	private byte[] poly;

	private byte[] ZEROES;

	private byte[] mac;

	private byte[] buf;

	private int bufOff;

	private IBlockCipher cipher;

	private int macSize;

	private byte[] Lu;

	private byte[] Lu2;

	/// <summary>
	/// create a standard MAC based on a CBC block cipher (64 or 128 bit block).
	/// This will produce an authentication code the length of the block size
	/// of the cipher.
	/// </summary>
	/// <param name="cipher">the cipher to be used as the basis of the MAC generation.</param>
	public CMac(IBlockCipher cipher) : this(cipher, cipher.GetBlockSize() * 8) {
	}

	/// <summary>
	/// create a standard MAC based on a block cipher with the size of the
	/// MAC been given in bits.
	/// </summary>
	/// <param name="cipher">the cipher to be used as the basis of the MAC generation.</param>
	/// <param name="macSizeInBits">the size of the MAC in bits, must be a multiple of 8 and &lt;= 128.</param>
	/// <remarks>
	/// Note: the size of the MAC must be at least 24 bits (FIPS Publication 81),
	/// or 16 bits if being used as a data authenticator (FIPS Publication 113),
	/// and in general should be less than the size of the block cipher as it reduces
	/// the chance of an exhaustive attack (see Handbook of Applied Cryptography).
	/// </remarks>
	public CMac(IBlockCipher cipher, int macSizeInBits) {
		if ((macSizeInBits % 8) != 0) {
			throw new System.ArgumentException("MAC size must be multiple of 8");
		}
		if (macSizeInBits > (cipher.GetBlockSize() * 8)) {
			throw new System.ArgumentException("MAC size must be less or equal to " + (cipher.GetBlockSize() * 8));
		}
		this.cipher = CbcBlockCipher.NewInstance(cipher);
		this.macSize = macSizeInBits / 8;
		this.poly = LookupPoly(cipher.GetBlockSize());
		mac = new byte[cipher.GetBlockSize()];
		buf = new byte[cipher.GetBlockSize()];
		ZEROES = new byte[cipher.GetBlockSize()];
		bufOff = 0;
	}

	public virtual string AlgorithmName {
		get {
			return cipher.AlgorithmName;
		}
	}

	private static int ShiftLeft(byte[] block, byte[] output) {
		int i = block.Length;
		int bit = 0;
		while (--i >= 0) {
			int b = block[i] & 0xff;
			output[i] = (byte)((b << 1) | bit);
			bit = (b >>> 7) & 1;
		}
		return bit;
	}

	private byte[] DoubleLu(byte[] @in) {
		byte[] ret = new byte[@in.Length];
		int carry = ShiftLeft(@in, ret);
		/*
		 * NOTE: This construction is an attempt at a constant-time implementation.
		 */
		int mask = (-carry) & 0xff;
		ret[@in.Length - 3] = unchecked((byte)(ret[@in.Length - 3] ^ ((sbyte)poly[1] & mask)));
		ret[@in.Length - 2] = unchecked((byte)(ret[@in.Length - 2] ^ ((sbyte)poly[2] & mask)));
		ret[@in.Length - 1] = unchecked((byte)(ret[@in.Length - 1] ^ ((sbyte)poly[3] & mask)));
		return ret;
	}

	private static byte[] LookupPoly(int blockSizeLength) {
		int xor;
		switch (blockSizeLength * 8) {
		case 64:
			xor = 0x1B;
			break;
		case 128:
			xor = 0x87;
			break;
		case 160:
			xor = 0x2D;
			break;
		case 192:
			xor = 0x87;
			break;
		case 224:
			xor = 0x309;
			break;
		case 256:
			xor = 0x425;
			break;
		case 320:
			xor = 0x1B;
			break;
		case 384:
			xor = 0x100D;
			break;
		case 448:
			xor = 0x851;
			break;
		case 512:
			xor = 0x125;
			break;
		case 768:
			xor = 0xA0011;
			break;
		case 1024:
			xor = 0x80043;
			break;
		case 2048:
			xor = 0x86001;
			break;
		default:
			throw new System.ArgumentException("Unknown block size for CMAC: " + (blockSizeLength * 8));
		}
		return Pack.IntToBigEndian(xor);
	}

	public virtual void Init(ICipherParameters @params) {
		Validate(@params);
		cipher.Init(true, @params);
		//initializes the L, Lu, Lu2 numbers
		byte[] L = new byte[ZEROES.Length];
		cipher.ProcessBlock(ZEROES, 0, L, 0);
		Lu = DoubleLu(L);
		Lu2 = DoubleLu(Lu);
		Reset();
	}

	internal virtual void Validate(ICipherParameters @params) {
		if (@params != null) {
			if (!(@params is KeyParameter)) {
				// CMAC mode does not permit IV to underlying CBC mode
				throw new System.ArgumentException("CMac mode only permits key to be set.");
			}
		}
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
		int gapLen = blockSize - bufOff;
		if (len > gapLen) {
			JavaSystem.Arraycopy(@in, inOff, buf, bufOff, gapLen);
			cipher.ProcessBlock(buf, 0, mac, 0);
			bufOff = 0;
			len -= gapLen;
			inOff += gapLen;
			while (len > blockSize) {
				cipher.ProcessBlock(@in, inOff, mac, 0);
				len -= blockSize;
				inOff += blockSize;
			}
		}
		JavaSystem.Arraycopy(@in, inOff, buf, bufOff, len);
		bufOff += len;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		int blockSize = cipher.GetBlockSize();
		byte[] lu;
		if (bufOff == blockSize) {
			lu = Lu;
		}
		else {
			(new ISO7816d4Padding()).AddPadding(buf, bufOff);
			lu = Lu2;
		}
		for (int i = 0; i < mac.Length; i++) {
			buf[i] ^= lu[i];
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
