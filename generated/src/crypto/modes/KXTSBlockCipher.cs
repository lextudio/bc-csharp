namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultBufferedBlockCipher = Org.BouncyCastle.Crypto.DefaultBufferedBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>Implementation of DSTU7624 XTS mode</summary>
public partial class KxtsBlockCipher : DefaultBufferedBlockCipher {
	/*
	 * Constants for GF(2^m) operations
	 *
	 * GF(2 ^ 128) -> x^128 + x^7 + x^2 + x + 1
	 * GF(2 ^ 256) -> x^256 + x^10 + x^5 + x^2 + 1
	 * GF(2 ^ 512) -> x^512 + x^8 + x^5 + x^2 + 1
	 */
	private const long RED_POLY_128 = 0x0087L;

	private const long RED_POLY_256 = 0x0425L;

	private const long RED_POLY_512 = 0x0125L;

	protected static long GetReductionPolynomial(int blockSize) {
		switch (blockSize) {
		case 16:
			return RED_POLY_128;
		case 32:
			return RED_POLY_256;
		case 64:
			return RED_POLY_512;
		default:
			throw new System.ArgumentException("Only 128, 256, and 512 -bit block sizes supported");
		}
	}

	private readonly int blockSize;

	private readonly long reductionPolynomial;

	private readonly long[] tw_init;

	private readonly long[] tw_current;

	private int counter;

	// key from the previous init, so an init with only an IV can re-key the engine for the new direction
	private ICipherParameters lastKey;

	public KxtsBlockCipher(IBlockCipher cipher) {
		//        super(cipher);
		this.cipher = cipher;
		this.blockSize = cipher.GetBlockSize();
		this.reductionPolynomial = GetReductionPolynomial(blockSize);
		this.tw_init = new long[blockSize >>> 3];
		this.tw_current = new long[blockSize >>> 3];
		this.counter = -1;
	}

	public override int GetOutputSize(int length) {
		return length;
	}

	public override int GetUpdateOutputSize(int len) {
		return len;
	}

	public override void Init(bool forEncryption, ICipherParameters parameters) {
		if (!(parameters is ParametersWithIV)) {
			throw new System.ArgumentException("Invalid parameters passed");
		}
		ParametersWithIV ivParam = (ParametersWithIV)parameters;
		parameters = ivParam.Parameters;
		if (parameters == null) {
			if (lastKey == null) {
				throw new System.ArgumentException("KXTS requires a key on the first init");
			}
			parameters = lastKey;
		}
		else {
			lastKey = parameters;
		}
		byte[] iv = ivParam.IV;
		/*
		 * TODO We need to check what the rule is supposed to be for IVs that aren't exactly one block.
		 *
		 * Given general little-endianness, presumably a short IV should be right-padded with zeroes.
		 */
		if (iv.Length != blockSize) {
			throw new System.ArgumentException("Currently only support IVs of exactly one block");
		}
		byte[] tweak = new byte[blockSize];
		JavaSystem.Arraycopy(iv, 0, tweak, 0, blockSize);
		cipher.Init(true, parameters);
		cipher.ProcessBlock(tweak, 0, tweak, 0);
		cipher.Init(forEncryption, parameters);
		Pack.LittleEndianToLong(tweak, 0, tw_init);
		JavaSystem.Arraycopy(tw_init, 0, tw_current, 0, tw_init.Length);
		counter = 0;
	}

	public override int ProcessByte(byte @in, byte[] @out, int outOff) {
		/*
		 * TODO This class isn't really behaving like a BufferedBlockCipher yet
		 */
		throw new System.InvalidOperationException("unsupported operation");
	}

	public override int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff) {
		if (input.Length - inOff < len) {
			throw new DataLengthException("Input buffer too short");
		}
		if (output.Length - outOff < len) {
			throw new OutputLengthException("Output buffer too short");
		}
		if (len % blockSize != 0) {
			throw new System.ArgumentException("Partial blocks not supported");
		}
		if (input == output && Arrays.SegmentsOverlap(inOff, len, outOff, len)) {
			input = new byte[len];
			JavaSystem.Arraycopy(output, inOff, input, 0, len);
			inOff = 0;
		}
		for (int pos = 0; pos < len; pos += blockSize) {
			ProcessBlock(input, inOff + pos, output, outOff + pos);
		}
		return len;
	}

	private void ProcessBlock(byte[] input, int inOff, byte[] output, int outOff) {
		/*
		 * A somewhat arbitrary limit of 2^32 - 1 blocks
		 */
		if (counter == -1) {
			throw new System.InvalidOperationException("Attempt to process too many blocks");
		}
		++counter;
		/*
		 * Multiply tweak by 'alpha', which is just 2
		 */
		GF_double(reductionPolynomial, tw_current);
		byte[] tweak = new byte[blockSize];
		Pack.LongToLittleEndian(tw_current, tweak, 0);
		byte[] buffer = new byte[blockSize];
		JavaSystem.Arraycopy(tweak, 0, buffer, 0, blockSize);
		for (int i = 0; i < blockSize; ++i) {
			buffer[i] ^= input[inOff + i];
		}
		cipher.ProcessBlock(buffer, 0, buffer, 0);
		for (int i = 0; i < blockSize; ++i) {
			output[outOff + i] = (byte)((sbyte)buffer[i] ^ (sbyte)tweak[i]);
		}
	}

	public override int DoFinal(byte[] output, int outOff) {
		Reset();
		return 0;
	}

	public override void Reset() {
		//        super.reset();
		cipher.Reset();
		JavaSystem.Arraycopy(tw_init, 0, tw_current, 0, tw_init.Length);
		counter = 0;
	}

	private static void GF_double(long redPoly, long[] z) {
		long c = 0;
		for (int i = 0; i < z.Length; ++i) {
			long zVal = z[i];
			long bit = zVal >>> 63;
			z[i] = (zVal << 1) ^ c;
			c = bit;
		}
		z[0] ^= redPoly & -c;
	}
}
