namespace Org.BouncyCastle.Crypto.Encodings;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;

/*
 * ISO 9796-1 padding. Note in the light of recent results you should
 * only use this with RSA (rather than the "simpler" Rabin keys) and you
 * should never use it with anything other than a hash (ie. even if the
 * message is small don't sign the message, sign it's hash) or some "random"
 * value. See your favorite search engine for details.
 */
public partial class ISO9796d1Encoding : IAsymmetricBlockCipher {
	private static readonly BigInteger SIXTEEN = BigInteger.ValueOf(16L);

	private static readonly BigInteger SIX = BigInteger.ValueOf(6L);

	private static byte[] shadows = new byte[] { 0xe, 0x3, 0x5, 0x8, 0x9, 0x4, 0x2, 0xf, 0x0, 0xd, 0xb, 0x6, 0x7, 0xa, 0xc, 0x1 };

	private static byte[] inverse = new byte[] { 0x8, 0xf, 0x6, 0x1, 0x5, 0x2, 0xb, 0xc, 0x3, 0x4, 0xd, 0xa, 0xe, 0x9, 0x0, 0x7 };

	private IAsymmetricBlockCipher engine;

	private bool forEncryption;

	private int bitSize;

	private int padBits = 0;

	private BigInteger modulus;

	public ISO9796d1Encoding(IAsymmetricBlockCipher cipher) {
		this.engine = cipher;
	}

	public virtual IAsymmetricBlockCipher UnderlyingCipher {
		get {
			return engine;
		}
	}

	public virtual void Init(bool forEncryption, ICipherParameters param) {
		RsaKeyParameters kParam = null;
		if (param is ParametersWithRandom) {
			ParametersWithRandom rParam = (ParametersWithRandom)param;
			kParam = (RsaKeyParameters)rParam.Parameters;
		}
		else {
			kParam = (RsaKeyParameters)param;
		}
		engine.Init(forEncryption, param);
		modulus = kParam.Modulus;
		bitSize = modulus.BitLength();
		this.forEncryption = forEncryption;
	}

	/*
	 * return the input block size. The largest message we can process
	 * is (key_size_in_bits + 3)/16, which in our world comes to
	 * key_size_in_bytes / 2.
	 */
	public virtual int GetInputBlockSize() {
		int baseBlockSize = engine.GetInputBlockSize();
		if (forEncryption) {
			return (baseBlockSize + 1) / 2;
		}
		else {
			return baseBlockSize;
		}
	}

	/*
	 * return the maximum possible size for the output.
	 */
	public virtual int GetOutputBlockSize() {
		int baseBlockSize = engine.GetOutputBlockSize();
		if (forEncryption) {
			return baseBlockSize;
		}
		else {
			return (baseBlockSize + 1) / 2;
		}
	}

	/*
	 * set the number of bits in the next message to be treated as
	 * pad bits.
	 */
	public virtual void SetPadBits(int padBits) {
		if (padBits > 7) {
			throw new System.ArgumentException("padBits > 7");
		}
		this.padBits = padBits;
	}

	/*
	 * retrieve the number of pad bits in the last decoded message.
	 */
	public virtual int GetPadBits() {
		return padBits;
	}

	public virtual byte[] ProcessBlock(byte[] @in, int inOff, int inLen) {
		if (forEncryption) {
			return EncodeBlock(@in, inOff, inLen);
		}
		else {
			return DecodeBlock(@in, inOff, inLen);
		}
	}

	private byte[] EncodeBlock(byte[] @in, int inOff, int inLen) {
		byte[] block = new byte[(bitSize + 7) / 8];
		int r = padBits + 1;
		int z = inLen;
		int t = (bitSize + 13) / 16;
		for (int i = 0; i < t; i += z) {
			if (i > t - z) {
				JavaSystem.Arraycopy(@in, inOff + inLen - (t - i), block, block.Length - t, t - i);
			}
			else {
				JavaSystem.Arraycopy(@in, inOff, block, block.Length - (i + z), z);
			}
		}
		for (int i = block.Length - 2 * t; i != block.Length; i += 2) {
			byte val = block[block.Length - t + i / 2];
			block[i] = (byte)(((sbyte)shadows[(val & 0xff) >>> 4] << 4) | (sbyte)shadows[val & 0x0f]);
			block[i + 1] = val;
		}
		block[block.Length - 2 * z] = unchecked((byte)(block[block.Length - 2 * z] ^ (r)));
		block[block.Length - 1] = (byte)(((sbyte)block[block.Length - 1] << 4) | 0x06);
		int maxBit = (8 - (bitSize - 1) % 8);
		int offSet = 0;
		if (maxBit != 8) {
			block[0] = unchecked((byte)(block[0] & (0xff >>> maxBit)));
			block[0] = unchecked((byte)(block[0] | (0x80 >>> maxBit)));
		}
		else {
			block[0] = 0x00;
			block[1] = unchecked((byte)(block[1] | (0x80)));
			offSet = 1;
		}
		return engine.ProcessBlock(block, offSet, block.Length - offSet);
	}

	/*
	 * @throws InvalidCipherTextException if the decrypted block is not a valid ISO 9796 bit string
	 */
	private byte[] DecodeBlock(byte[] @in, int inOff, int inLen) {
		byte[] block = engine.ProcessBlock(@in, inOff, inLen);
		int r = 1;
		int t = (bitSize + 13) / 16;
		BigInteger iS = new BigInteger(1, block);
		BigInteger iR;
		if (iS.Mod(SIXTEEN).Equals(SIX)) {
			iR = iS;
		}
		else if ((modulus.Subtract(iS)).Mod(SIXTEEN).Equals(SIX)) {
			iR = modulus.Subtract(iS);
		}
		else {
			throw new InvalidCipherTextException("resulting integer iS or (modulus - iS) is not congruent to 6 mod 16");
		}
		block = ConvertOutputDecryptOnly(iR);
		if ((block[block.Length - 1] & 0x0f) != 0x6) {
			throw new InvalidCipherTextException("invalid forcing byte in block");
		}
		block[block.Length - 1] = (byte)(((block[block.Length - 1] & 0xff) >>> 4) | ((sbyte)(inverse[(block[block.Length - 2] & 0xff) >> 4]) << 4));
		block[0] = (byte)(((sbyte)shadows[(block[1] & 0xff) >>> 4] << 4) | (sbyte)shadows[block[1] & 0x0f]);
		bool boundaryFound = false;
		int boundary = 0;
		for (int i = block.Length - 1; i >= block.Length - 2 * t; i -= 2) {
			int val = (((sbyte)shadows[(block[i] & 0xff) >>> 4] << 4) | (sbyte)shadows[block[i] & 0x0f]);
			if ((((sbyte)block[i - 1] ^ val) & 0xff) != 0) {
				if (!boundaryFound) {
					boundaryFound = true;
					r = ((sbyte)block[i - 1] ^ val) & 0xff;
					boundary = i - 1;
				}
				else {
					throw new InvalidCipherTextException("invalid tsums in block");
				}
			}
		}
		block[boundary] = 0;
		byte[] nblock = new byte[(block.Length - boundary) / 2];
		for (int i = 0; i < nblock.Length; i++) {
			nblock[i] = block[2 * i + boundary + 1];
		}
		padBits = r - 1;
		return nblock;
	}

	private static byte[] ConvertOutputDecryptOnly(BigInteger result) {
		byte[] output = result.ToByteArray();
		if (output[0] == 0) {
			byte[] tmp = new byte[output.Length - 1];
			JavaSystem.Arraycopy(output, 1, tmp, 0, tmp.Length);
			return tmp;
		}
		return output;
	}
}
