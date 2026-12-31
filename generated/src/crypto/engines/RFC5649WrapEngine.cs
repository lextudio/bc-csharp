namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IWrapper = Org.BouncyCastle.Crypto.IWrapper;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

/// <summary>
/// An implementation of the AES Key Wrap with Padding specification
/// as described in RFC 5649.
/// </summary>
/// <remarks>
/// For details on the specification see:
/// <see href="https://tools.ietf.org/html/rfc5649">https://tools.ietf.org/html/rfc5649</see>
/// </remarks>
public partial class Rfc5649WrapEngine : IWrapper {
	// The AIV as defined in the RFC
	private static readonly byte[] DEFAULT_IV = new byte[] { unchecked((byte)(0xa6)), unchecked((byte)(0x59)), unchecked((byte)(0x59)), unchecked((byte)(0xa6)) };

	private readonly IBlockCipher engine;

	private readonly byte[] preIV = new byte[4];

	private KeyParameter param = null;

	private bool forWrapping = true;

	public Rfc5649WrapEngine(IBlockCipher engine) {
		this.engine = engine;
	}

	public virtual void Init(bool forWrapping, ICipherParameters param) {
		this.forWrapping = forWrapping;
		if (param is ParametersWithRandom) {
			param = ((ParametersWithRandom)param).Parameters;
		}
		if (param is KeyParameter) {
			this.param = (KeyParameter)param;
			JavaSystem.Arraycopy(DEFAULT_IV, 0, preIV, 0, 4);
		}
		else if (param is ParametersWithIV) {
			ParametersWithIV withIV = (ParametersWithIV)param;
			byte[] iv = withIV.IV;
			if (iv.Length != 4) {
				throw new System.ArgumentException("IV length not equal to 4");
			}
			this.param = (KeyParameter)withIV.Parameters;
			JavaSystem.Arraycopy(iv, 0, this.preIV, 0, 4);
		}
		else {
			throw new System.ArgumentException("invalid parameter passed to " + AlgorithmName + " init - " + param.GetType().GetName());
		}
	}

	public virtual string AlgorithmName {
		get {
			return engine.AlgorithmName;
		}
	}

	/// <summary>
	/// Pads the plaintext (i.e., the key to be wrapped)
	/// as per section 4.1 of RFC 5649.
	/// </summary>
	/// <param name="plaintext">The key being wrapped.</param>
	/// <returns>The padded key.</returns>
	private byte[] PadPlaintext(byte[] plaintext) {
		int plaintextLength = plaintext.Length;
		int numOfZerosToAppend = (8 - (plaintextLength % 8)) % 8;
		byte[] paddedPlaintext = new byte[plaintextLength + numOfZerosToAppend];
		JavaSystem.Arraycopy(plaintext, 0, paddedPlaintext, 0, plaintextLength);
		if (numOfZerosToAppend != 0) {
			// plaintext (i.e., key to be wrapped) does not have
			// a multiple of 8 octet blocks so it must be padded
			byte[] zeros = new byte[numOfZerosToAppend];
			JavaSystem.Arraycopy(zeros, 0, paddedPlaintext, plaintextLength, numOfZerosToAppend);
		}
		return paddedPlaintext;
	}

	public virtual byte[] Wrap(byte[] @in, int inOff, int inLen) {
		if (!forWrapping) {
			throw new System.InvalidOperationException("not set for wrapping");
		}
		byte[] iv = new byte[8];
		// copy in the fixed portion of the AIV
		JavaSystem.Arraycopy(preIV, 0, iv, 0, 4);
		// copy in the MLI (size of key to be wrapped) after the AIV
		Pack.IntToBigEndian(inLen, iv, 4);
		// get the relevant plaintext to be wrapped
		byte[] relevantPlaintext = new byte[inLen];
		JavaSystem.Arraycopy(@in, inOff, relevantPlaintext, 0, inLen);
		byte[] paddedPlaintext = PadPlaintext(relevantPlaintext);
		if (paddedPlaintext.Length == 8) {
			// if the padded plaintext contains exactly 8 octets,
			// then prepend iv and encrypt using AES in ECB mode.
			// prepend the IV to the plaintext
			byte[] paddedPlainTextWithIV = new byte[paddedPlaintext.Length + iv.Length];
			JavaSystem.Arraycopy(iv, 0, paddedPlainTextWithIV, 0, iv.Length);
			JavaSystem.Arraycopy(paddedPlaintext, 0, paddedPlainTextWithIV, iv.Length, paddedPlaintext.Length);
			engine.Init(true, param);
			for (int i = 0, blockSize = engine.GetBlockSize(); i < paddedPlainTextWithIV.Length; i += blockSize) {
				engine.ProcessBlock(paddedPlainTextWithIV, i, paddedPlainTextWithIV, i);
			}
			return paddedPlainTextWithIV;
		}
		else {
			// otherwise, apply the RFC 3394 wrap to
			// the padded plaintext with the new IV
			Rfc3394WrapEngine wrapper = new Rfc3394WrapEngine(engine);
			ParametersWithIV paramsWithIV = new ParametersWithIV(param, iv);
			wrapper.Init(true, paramsWithIV);
			return wrapper.Wrap(paddedPlaintext, 0, paddedPlaintext.Length);
		}
	}

	public virtual byte[] Unwrap(byte[] @in, int inOff, int inLen) {
		if (forWrapping) {
			throw new System.InvalidOperationException("not set for unwrapping");
		}
		int n = inLen / 8;
		if ((n * 8) != inLen) {
			throw new InvalidCipherTextException("unwrap data must be a multiple of 8 bytes");
		}
		if (n <= 1) {
			throw new InvalidCipherTextException("unwrap data must be at least 16 bytes");
		}
		byte[] relevantCiphertext = new byte[inLen];
		JavaSystem.Arraycopy(@in, inOff, relevantCiphertext, 0, inLen);
		byte[] decrypted = new byte[inLen];
		byte[] paddedPlaintext;
		byte[] extractedAIV = new byte[8];
		if (n == 2) {
			// When there are exactly two 64-bit blocks of ciphertext,
			// they are decrypted as a single block using AES in ECB.
			engine.Init(false, param);
			for (int i = 0, blockSize = engine.GetBlockSize(); i < relevantCiphertext.Length; i += blockSize) {
				engine.ProcessBlock(relevantCiphertext, i, decrypted, i);
			}
			// extract the AIV
			JavaSystem.Arraycopy(decrypted, 0, extractedAIV, 0, extractedAIV.Length);
			paddedPlaintext = new byte[decrypted.Length - extractedAIV.Length];
			JavaSystem.Arraycopy(decrypted, extractedAIV.Length, paddedPlaintext, 0, paddedPlaintext.Length);
		}
		else {
			// Otherwise, unwrap as per RFC 3394 but don't check IV the same way
			decrypted = Rfc3394UnwrapNoIvCheck(@in, inOff, inLen, extractedAIV);
			paddedPlaintext = decrypted;
		}
		// Decompose the extracted AIV to the fixed portion and the MLI
		byte[] extractedHighOrderAIV = new byte[4];
		JavaSystem.Arraycopy(extractedAIV, 0, extractedHighOrderAIV, 0, 4);
		int mli = Pack.BigEndianToInt(extractedAIV, 4);
		// Even if a check fails we still continue and check everything
		// else in order to avoid certain timing based side-channel attacks.
		// Check the fixed portion of the AIV
		bool isValid = Arrays.ConstantTimeAreEqual(extractedHighOrderAIV, preIV);
		// Check the MLI against the actual length
		int upperBound = paddedPlaintext.Length;
		int lowerBound = upperBound - 8;
		if (mli <= lowerBound) {
			isValid = false;
		}
		if (mli > upperBound) {
			isValid = false;
		}
		// Check the number of padding zeros
		int expectedZeros = upperBound - mli;
		if (expectedZeros >= 8 || expectedZeros < 0) {
			// We have to pick a "typical" amount of padding to avoid timing attacks.
			isValid = false;
			expectedZeros = 4;
		}
		byte[] zeros = new byte[expectedZeros];
		byte[] pad = new byte[expectedZeros];
		JavaSystem.Arraycopy(paddedPlaintext, paddedPlaintext.Length - expectedZeros, pad, 0, expectedZeros);
		if (!Arrays.ConstantTimeAreEqual(pad, zeros)) {
			isValid = false;
		}
		if (!isValid) {
			throw new InvalidCipherTextException("checksum failed");
		}
		// Extract the plaintext from the padded plaintext
		byte[] plaintext = new byte[mli];
		JavaSystem.Arraycopy(paddedPlaintext, 0, plaintext, 0, plaintext.Length);
		return plaintext;
	}

	/// <summary>
	/// Performs steps 1 and 2 of the unwrap process defined in RFC 3394.
	/// This code is duplicated from RFC3394WrapEngine because that class
	/// will throw an error during unwrap because the IV won't match up.
	/// </summary>
	/// <returns>Unwrapped data.</returns>
	private byte[] Rfc3394UnwrapNoIvCheck(byte[] @in, int inOff, int inLen, byte[] extractedAIV) {
		byte[] block = new byte[inLen - 8];
		byte[] buf = new byte[16];
		JavaSystem.Arraycopy(@in, inOff, buf, 0, 8);
		JavaSystem.Arraycopy(@in, inOff + 8, block, 0, inLen - 8);
		engine.Init(false, param);
		int n = inLen / 8;
		n = n - 1;
		for (int j = 5; j >= 0; j--) {
			for (int i = n; i >= 1; i--) {
				JavaSystem.Arraycopy(block, 8 * (i - 1), buf, 8, 8);
				int t = n * j + i;
				for (int k = 1; t != 0; k++) {
					buf[8 - k] ^= (byte)t;
					t >>>= 8;
				}
				engine.ProcessBlock(buf, 0, buf, 0);
				JavaSystem.Arraycopy(buf, 8, block, 8 * (i - 1), 8);
			}
		}
		JavaSystem.Arraycopy(buf, 0, extractedAIV, 0, 8);
		return block;
	}
}
