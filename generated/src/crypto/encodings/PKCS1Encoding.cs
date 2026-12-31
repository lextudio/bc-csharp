namespace Org.BouncyCastle.Crypto.Encodings;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using Properties = Org.BouncyCastle.Utilities.Properties;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// this does your basic PKCS 1 v1.5 padding - whether or not you should be using this
/// depends on your application - see PKCS1 Version 2 for details.
/// </summary>
public partial class Pkcs1Encoding : IAsymmetricBlockCipher {
	/// <remarks>Deprecated. use NOT_STRICT_LENGTH_ENABLED_PROPERTY</remarks>
	public const string StrictLengthEnabledProperty = "org.bouncycastle.pkcs1.strict";

	/// <summary>
	/// some providers fail to include the leading zero in PKCS1 encoded blocks. If you need to
	/// work with one of these set the system property org.bouncycastle.pkcs1.not_strict to true.
	/// </summary>
	/// <remarks>
	/// The system property is checked during construction of the encoding object, it is set to
	/// false by default.
	/// </remarks>
	public const string NotStrictLengthEnabledProperty = "org.bouncycastle.pkcs1.not_strict";

	private const int HEADER_LENGTH = 10;

	private SecureRandom random;

	private IAsymmetricBlockCipher engine;

	private bool forEncryption;

	private bool forPrivateKey;

	private bool useStrictLength;

	private int pLen = -1;

	private byte[] fallback = null;

	private byte[] blockBuffer;

	/// <summary>Basic constructor.</summary>
	public Pkcs1Encoding(IAsymmetricBlockCipher cipher) {
		this.engine = cipher;
		this.useStrictLength = UseStrict();
	}

	/// <summary>Constructor for decryption with a fixed plaintext length.</summary>
	/// <param name="cipher">The cipher to use for cryptographic operation.</param>
	/// <param name="pLen">Length of the expected plaintext.</param>
	public Pkcs1Encoding(IAsymmetricBlockCipher cipher, int pLen) {
		this.engine = cipher;
		this.useStrictLength = UseStrict();
		this.pLen = pLen;
	}

	/// <summary>
	/// Constructor for decryption with a fixed plaintext length and a fallback
	/// value that is returned, if the padding is incorrect.
	/// </summary>
	/// <param name="cipher">The cipher to use for cryptographic operation.</param>
	/// <param name="fallback">The fallback value, we don't do an arraycopy here.</param>
	public Pkcs1Encoding(IAsymmetricBlockCipher cipher, byte[] fallback) {
		this.engine = cipher;
		this.useStrictLength = UseStrict();
		this.fallback = fallback;
		this.pLen = fallback.Length;
	}

	//
	// for J2ME compatibility
	//
	private bool UseStrict() {
		if (Properties.IsOverrideSetTo(NotStrictLengthEnabledProperty, true)) {
			return false;
		}
		return !Properties.IsOverrideSetTo(StrictLengthEnabledProperty, false);
	}

	public virtual IAsymmetricBlockCipher UnderlyingCipher {
		get {
			return engine;
		}
	}

	public virtual void Init(bool forEncryption, ICipherParameters param) {
		AsymmetricKeyParameter kParam;
		if (param is ParametersWithRandom) {
			ParametersWithRandom rParam = (ParametersWithRandom)param;
			this.random = rParam.Random;
			kParam = (AsymmetricKeyParameter)rParam.Parameters;
		}
		else {
			kParam = (AsymmetricKeyParameter)param;
			if (!kParam.IsPrivate && forEncryption) {
				this.random = CryptoServicesRegistrar.SecureRandom;
			}
		}
		engine.Init(forEncryption, param);
		this.forPrivateKey = kParam.IsPrivate;
		this.forEncryption = forEncryption;
		this.blockBuffer = new byte[engine.OutputBlockSize];
		if (pLen > 0 && fallback == null && random == null) {
			throw new System.ArgumentException("encoder requires random");
		}
	}

	public virtual int InputBlockSize {
		get {
			int baseBlockSize = engine.InputBlockSize;
			if (forEncryption) {
				return baseBlockSize - HEADER_LENGTH;
			}
			else {
				return baseBlockSize;
			}
		}
	}

	public virtual int OutputBlockSize {
		get {
			int baseBlockSize = engine.OutputBlockSize;
			if (forEncryption) {
				return baseBlockSize;
			}
			else {
				return baseBlockSize - HEADER_LENGTH;
			}
		}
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
		if (inLen > InputBlockSize) {
			throw new System.ArgumentException("input data too large");
		}
		byte[] block = new byte[engine.InputBlockSize];
		if (forPrivateKey) {
			block[0] = 0x01;
			// type code 1
			for (int i = 1; i != block.Length - inLen - 1; i++) {
				block[i] = unchecked((byte)(0xFF));
			}
		}
		else {
			random.NextBytes(block);
			// random fill
			block[0] = 0x02;
			// type code 2
			//
			// a zero byte marks the end of the padding, so all
			// the pad bytes must be non-zero.
			//
			for (int i = 1; i != block.Length - inLen - 1; i++) {
				while (block[i] == 0) {
					block[i] = (byte)random.NextInt();
				}
			}
		}
		block[block.Length - inLen - 1] = 0x00;
		// mark the end of the padding
		JavaSystem.Arraycopy(@in, inOff, block, block.Length - inLen, inLen);
		return engine.ProcessBlock(block, 0, block.Length);
	}

	/// <summary>
	/// Check the argument is a valid encoding with type 1. Returns the plaintext length if valid, or -1 if invalid.
	/// </summary>
	private static int CheckPkcs1Encoding1(byte[] buf) {
		int foundZeroMask = 0;
		int lastPadPos = 0;
		// The first byte should be 0x01
		int badPadSign = -((buf[0] & 0xFF) ^ 0x01);
		// There must be a zero terminator for the padding somewhere
		for (int i = 1; i < buf.Length; ++i) {
			int padByte = buf[i] & 0xFF;
			int is0x00Mask = ((padByte ^ 0x00) - 1) >> 31;
			int is0xFFMask = ((padByte ^ 0xFF) - 1) >> 31;
			lastPadPos ^= i & ~foundZeroMask & is0x00Mask;
			foundZeroMask |= is0x00Mask;
			badPadSign |= ~(foundZeroMask | is0xFFMask);
		}
		// The header should be at least 10 bytes
		badPadSign |= lastPadPos - 9;
		int plaintextLength = buf.Length - 1 - lastPadPos;
		return plaintextLength | badPadSign >> 31;
	}

	/// <summary>
	/// Check the argument is a valid encoding with type 2. Returns the plaintext length if valid, or -1 if invalid.
	/// </summary>
	private static int CheckPkcs1Encoding2(byte[] buf) {
		int foundZeroMask = 0;
		int lastPadPos = 0;
		// The first byte should be 0x02
		int badPadSign = -((buf[0] & 0xFF) ^ 0x02);
		// There must be a zero terminator for the padding somewhere
		for (int i = 1; i < buf.Length; ++i) {
			int padByte = buf[i] & 0xFF;
			int is0x00Mask = ((padByte ^ 0x00) - 1) >> 31;
			lastPadPos ^= i & ~foundZeroMask & is0x00Mask;
			foundZeroMask |= is0x00Mask;
		}
		// The header should be at least 10 bytes
		badPadSign |= lastPadPos - 9;
		int plaintextLength = buf.Length - 1 - lastPadPos;
		return plaintextLength | badPadSign >> 31;
	}

	/// <summary>
	/// Check the argument is a valid encoding with type 2 of a plaintext with the given length. Returns 0 if
	/// valid, or -1 if invalid.
	/// </summary>
	private static int CheckPkcs1Encoding2(byte[] buf, int plaintextLength) {
		// The first byte should be 0x02
		int badPadSign = -((buf[0] & 0xFF) ^ 0x02);
		int lastPadPos = buf.Length - 1 - plaintextLength;
		// The header should be at least 10 bytes
		badPadSign |= lastPadPos - 9;
		// All pad bytes before the last one should be non-zero
		for (int i = 1; i < lastPadPos; ++i) {
			badPadSign |= (buf[i] & 0xFF) - 1;
		}
		// Last pad byte should be zero
		badPadSign |= -(buf[lastPadPos] & 0xFF);
		return badPadSign >> 31;
	}

	/// <summary>Decode PKCS#1.5 encoding, and return a random value if the padding is not correct.</summary>
	/// <param name="in">The encrypted block.</param>
	/// <param name="inOff">Offset in the encrypted block.</param>
	/// <param name="inLen">
	/// Length of the encrypted block.
	///              //@param pLen Length of the desired output.
	/// </param>
	/// <returns>The plaintext without padding, or a random value if the padding was incorrect.</returns>
	/// <exception cref="InvalidCipherTextException"></exception>
	private byte[] DecodeBlockOrRandom(byte[] @in, int inOff, int inLen) {
		if (!forPrivateKey) {
			throw new InvalidCipherTextException("sorry, this method is only for decryption, not for signing");
		}
		int plaintextLength = this.pLen;
		byte[] random = fallback;
		if (fallback == null) {
			random = new byte[plaintextLength];
			this.random.NextBytes(random);
		}
		int badPadMask = 0;
		int strictBlockSize = engine.OutputBlockSize;
		byte[] block = engine.ProcessBlock(@in, inOff, inLen);
		byte[] data = block;
		if (block.Length != strictBlockSize) {
			if (useStrictLength || block.Length < strictBlockSize) {
				data = blockBuffer;
			}
		}
		badPadMask |= CheckPkcs1Encoding2(data, plaintextLength);
		/*
		 * Now, to a constant time constant memory copy of the decrypted value
		 * or the random value, depending on the validity of the padding.
		 */
		int dataOff = data.Length - plaintextLength;
		byte[] result = new byte[plaintextLength];
		for (int i = 0; i < plaintextLength; ++i) {
			result[i] = (byte)(((sbyte)data[dataOff + i] & ~badPadMask) | ((sbyte)random[i] & badPadMask));
		}
		Arrays.Fill(block, unchecked((byte)(0)));
		Arrays.Fill(blockBuffer, 0, JavaMath.Max(0, blockBuffer.Length - block.Length), unchecked((byte)(0)));
		return result;
	}

	/// <exception cref="InvalidCipherTextException">if the decrypted block is not in PKCS1 format.</exception>
	private byte[] DecodeBlock(byte[] @in, int inOff, int inLen) {
		/*
		 * If the length of the expected plaintext is known, we use a constant-time decryption.
		 * If the decryption fails, we return a random value.
		 */
		if (forPrivateKey && this.pLen != -1) {
			return this.DecodeBlockOrRandom(@in, inOff, inLen);
		}
		int strictBlockSize = engine.OutputBlockSize;
		byte[] block = engine.ProcessBlock(@in, inOff, inLen);
		bool incorrectLength = useStrictLength & (block.Length != strictBlockSize);
		byte[] data = block;
		if (block.Length < strictBlockSize) {
			data = blockBuffer;
		}
		int plaintextLength = forPrivateKey ? CheckPkcs1Encoding2(data) : CheckPkcs1Encoding1(data);
		try {
			if (plaintextLength < 0) {
				throw new InvalidCipherTextException("block incorrect");
			}
			if (incorrectLength) {
				throw new InvalidCipherTextException("block incorrect size");
			}
			byte[] result = new byte[plaintextLength];
			JavaSystem.Arraycopy(data, data.Length - plaintextLength, result, 0, plaintextLength);
			return result;
		}
		finally {
			Arrays.Fill(block, unchecked((byte)(0)));
			Arrays.Fill(blockBuffer, 0, JavaMath.Max(0, blockBuffer.Length - block.Length), unchecked((byte)(0)));
		}
	}
}
