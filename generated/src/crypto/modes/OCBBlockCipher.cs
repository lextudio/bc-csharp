namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Longs = Org.BouncyCastle.Utilities.Longs;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// An implementation of <see href="https://tools.ietf.org/html/rfc7253">RFC 7253 on The OCB
/// Authenticated-Encryption Algorithm</see>. For those still concerned about the original patents
/// around this, please see:
/// </summary>
/// <remarks>
/// <para>
/// https://mailarchive.ietf.org/arch/msg/cfrg/qLTveWOdTJcLn4HP3ev-vrj05Vg/
/// </para>
/// Text reproduced below.
///
/// Phillip Rogaway &gt;rogaway@cs.ucdavis.edu&lt; Sat, 27 February 2021 02:46 UTCShow header
///
/// I can confirm that I have abandoned all OCB patents
/// and placed into the public domain all OCB-related IP of mine.
/// While I have been telling people this for quite some time, I don't
/// think I ever made a proper announcement to the CFRG or on the
/// OCB webpage. Consider that done.
/// </remarks>
public partial class OcbBlockCipher : IAeadBlockCipher {
	private const int BLOCK_SIZE = 16;

	private IBlockCipher hashCipher;

	private IBlockCipher mainCipher;

	/*
	 * CONFIGURATION
	 */
	private bool forEncryption;

	private int macSize;

	private byte[] initialAssociatedText;

	/*
	 * KEY-DEPENDENT
	 */
	// NOTE: elements are lazily calculated
	private Vector<object> L;

	private byte[] L_Asterisk;

	private byte[] L_Dollar;

	/*
	 * NONCE-DEPENDENT
	 */
	private byte[] KtopInput = null;

	private byte[] Stretch = new byte[24];

	private byte[] OffsetMAIN_0 = new byte[16];

	// Previous (nonce, key) seen on init(true, ...) - used only to reject nonce reuse for encryption.
	private byte[] lastN = null;

	private byte[] lastKey = null;

	/*
	 * PER-ENCRYPTION/DECRYPTION
	 */
	private byte[] hashBlock;

	private byte[] mainBlock;

	private int hashBlockPos;

	private int mainBlockPos;

	private long hashBlockCount;

	private long mainBlockCount;

	private byte[] OffsetHASH;

	private byte[] Sum;

	private byte[] OffsetMAIN = new byte[16];

	private byte[] Checksum;

	// NOTE: The MAC value is preserved after doFinal
	private byte[] macBlock;

	// set by an encryption doFinal, or a reset() after message data; cleared only by init
	private bool nonceUsed;

	public OcbBlockCipher(IBlockCipher hashCipher, IBlockCipher mainCipher) {
		if (hashCipher == null) {
			throw new System.ArgumentException("'hashCipher' cannot be null");
		}
		if (hashCipher.GetBlockSize() != BLOCK_SIZE) {
			throw new System.ArgumentException("'hashCipher' must have a block size of " + BLOCK_SIZE);
		}
		if (mainCipher == null) {
			throw new System.ArgumentException("'mainCipher' cannot be null");
		}
		if (mainCipher.GetBlockSize() != BLOCK_SIZE) {
			throw new System.ArgumentException("'mainCipher' must have a block size of " + BLOCK_SIZE);
		}
		if (!hashCipher.AlgorithmName.Equals(mainCipher.AlgorithmName)) {
			throw new System.ArgumentException("'hashCipher' and 'mainCipher' must be the same algorithm");
		}
		this.hashCipher = hashCipher;
		this.mainCipher = mainCipher;
	}

	public virtual IBlockCipher UnderlyingCipher {
		get {
			return mainCipher;
		}
	}

	public virtual string AlgorithmName {
		get {
			return mainCipher.AlgorithmName + "/OCB";
		}
	}

	public virtual void Init(bool forEncryption, ICipherParameters parameters) {
		bool oldForEncryption = this.forEncryption;
		this.forEncryption = forEncryption;
		this.macBlock = null;
		KeyParameter keyParameter;
		byte[] N;
		if (parameters is AeadParameters) {
			AeadParameters aeadParameters = (AeadParameters)parameters;
			N = aeadParameters.Nonce;
			initialAssociatedText = aeadParameters.AssociatedText;
			int macSizeBits = aeadParameters.MacSize;
			if (macSizeBits < 64 || macSizeBits > 128 || macSizeBits % 8 != 0) {
				throw new System.ArgumentException("Invalid value for MAC size: " + macSizeBits);
			}
			macSize = macSizeBits / 8;
			keyParameter = aeadParameters.Key;
		}
		else if (parameters is ParametersWithIV) {
			ParametersWithIV parametersWithIV = (ParametersWithIV)parameters;
			N = parametersWithIV.IV;
			initialAssociatedText = null;
			macSize = 16;
			keyParameter = (KeyParameter)parametersWithIV.Parameters;
		}
		else {
			throw new System.ArgumentException("invalid parameters passed to OCB");
		}
		this.hashBlock = new byte[16];
		this.mainBlock = new byte[forEncryption ? BLOCK_SIZE : (BLOCK_SIZE + macSize)];
		if (N == null) {
			N = new byte[0];
		}
		if (N.Length > 15) {
			throw new System.ArgumentException("IV must be no more than 15 bytes");
		}
		// RFC 7253 sec. 5.1 ("It is crucial that, as one encrypts, one does not repeat a nonce"),
		// and the general AEAD rule of RFC 5116 sec. 2.1, require a distinct nonce per encryption
		// under a given key; reuse collapses OCB's security (offset and keystream reuse, and per
		// RFC 7253 makes forgery trivial). That obligation is the caller's, so this guard enforces
		// it defensively, mirroring GCMBlockCipher. A null key parameter (explicit key re-use) with
		// a repeated nonce is also caught. A fresh nonce or key, or init for decryption, are unaffected;
		// reuse without a new init is refused separately (nonceUsed).
		if (forEncryption && lastN != null && Arrays.AreEqual(lastN, N)) {
			if (keyParameter == null) {
				throw new System.ArgumentException("cannot reuse nonce for OCB encryption");
			}
			if (Arrays.AreEqual(lastKey, keyParameter.Key)) {
				throw new System.ArgumentException("cannot reuse nonce for OCB encryption");
			}
		}
		lastN = N;
		if (keyParameter != null) {
			lastKey = keyParameter.Key;
		}
		/*
		 * KEY-DEPENDENT INITIALISATION
		 */
		if (keyParameter != null) {
			// hashCipher always used in forward mode
			hashCipher.Init(true, keyParameter);
			mainCipher.Init(forEncryption, keyParameter);
			KtopInput = null;
		}
		else if (oldForEncryption != forEncryption) {
			throw new System.ArgumentException("cannot change encrypting state without providing key.");
		}
		this.L_Asterisk = new byte[16];
		hashCipher.ProcessBlock(L_Asterisk, 0, L_Asterisk, 0);
		this.L_Dollar = OCB_double(L_Asterisk);
		this.L = new Vector<object>();
		this.L.AddElement(OCB_double(L_Dollar));
		/*
		 * NONCE-DEPENDENT AND PER-ENCRYPTION/DECRYPTION INITIALISATION
		 */
		int bottom = ProcessNonce(N);
		int bits = bottom % 8;
		int bytes = bottom / 8;
		if (bits == 0) {
			JavaSystem.Arraycopy(Stretch, bytes, OffsetMAIN_0, 0, 16);
		}
		else {
			for (int i = 0; i < 16; ++i) {
				int b1 = Stretch[bytes] & 0xff;
				int b2 = Stretch[++bytes] & 0xff;
				this.OffsetMAIN_0[i] = (byte)((b1 << bits) | (b2 >>> (8 - bits)));
			}
		}
		this.hashBlockPos = 0;
		this.mainBlockPos = 0;
		this.hashBlockCount = 0;
		this.mainBlockCount = 0;
		this.OffsetHASH = new byte[16];
		this.Sum = new byte[16];
		JavaSystem.Arraycopy(this.OffsetMAIN_0, 0, this.OffsetMAIN, 0, 16);
		this.Checksum = new byte[16];
		this.nonceUsed = false;
		if (initialAssociatedText != null) {
			ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
		}
	}

	protected virtual int ProcessNonce(byte[] N) {
		byte[] nonce = new byte[16];
		JavaSystem.Arraycopy(N, 0, nonce, nonce.Length - N.Length, N.Length);
		nonce[0] = (byte)(macSize << 4);
		nonce[15 - N.Length] = unchecked((byte)(nonce[15 - N.Length] | (1)));
		int bottom = nonce[15] & 0x3F;
		nonce[15] = unchecked((byte)(nonce[15] & (0xC0)));
		/*
		 * When used with incrementing nonces, the cipher is only applied once every 64 inits.
		 */
		if (KtopInput == null || !Arrays.AreEqual(nonce, KtopInput)) {
			byte[] Ktop = new byte[16];
			KtopInput = nonce;
			hashCipher.ProcessBlock(KtopInput, 0, Ktop, 0);
			JavaSystem.Arraycopy(Ktop, 0, Stretch, 0, 16);
			for (int i = 0; i < 8; ++i) {
				Stretch[16 + i] = (byte)((sbyte)Ktop[i] ^ (sbyte)Ktop[i + 1]);
			}
		}
		return bottom;
	}

	public virtual byte[] Mac {
		get {
			if (macBlock == null) {
				return new byte[macSize];
			}
			return Arrays.Clone(macBlock);
		}
	}

	public virtual int GetOutputSize(int len) {
		int totalData = len + mainBlockPos;
		if (forEncryption) {
			return totalData + macSize;
		}
		return totalData < macSize ? 0 : totalData - macSize;
	}

	public virtual int GetUpdateOutputSize(int len) {
		int totalData = len + mainBlockPos;
		if (!forEncryption) {
			if (totalData < macSize) {
				return 0;
			}
			totalData -= macSize;
		}
		return totalData - totalData % BLOCK_SIZE;
	}

	public virtual void ProcessAadByte(byte input) {
		hashBlock[hashBlockPos] = input;
		if (++hashBlockPos == hashBlock.Length) {
			ProcessHashBlock();
		}
	}

	public virtual void ProcessAadBytes(byte[] input, int off, int len) {
		for (int i = 0; i < len; ++i) {
			hashBlock[hashBlockPos] = input[off + i];
			if (++hashBlockPos == hashBlock.Length) {
				ProcessHashBlock();
			}
		}
	}

	public virtual int ProcessByte(byte input, byte[] output, int outOff) {
		CheckNonceUnused();
		mainBlock[mainBlockPos] = input;
		if (++mainBlockPos == mainBlock.Length) {
			ProcessMainBlock(output, outOff);
			return BLOCK_SIZE;
		}
		return 0;
	}

	public virtual int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff) {
		CheckNonceUnused();
		if (input.Length < (inOff + len)) {
			throw new DataLengthException("Input buffer too short");
		}
		int resultLen = 0;
		if (input == output && Arrays.SegmentsOverlap(inOff, len, outOff, GetUpdateOutputSize(len))) {
			input = new byte[len];
			JavaSystem.Arraycopy(output, inOff, input, 0, len);
			inOff = 0;
		}
		for (int i = 0; i < len; ++i) {
			mainBlock[mainBlockPos] = input[inOff + i];
			if (++mainBlockPos == mainBlock.Length) {
				ProcessMainBlock(output, outOff + resultLen);
				resultLen += BLOCK_SIZE;
			}
		}
		return resultLen;
	}

	public virtual int DoFinal(byte[] output, int outOff) {
		CheckNonceUnused();
		if (!forEncryption && mainBlockPos < macSize) {
			throw new InvalidCipherTextException("data too short");
		}
		if (output.Length - outOff < mainBlockPos + (forEncryption ? macSize : -macSize)) {
			throw new OutputLengthException("Output buffer too short");
		}
		// the final block may be written out before the tag, so the nonce counts as used from here
		if (forEncryption) {
			nonceUsed = true;
		}
		/*
		 * For decryption, get the tag from the end of the message
		 */
		byte[] tag = null;
		if (!forEncryption) {
			if (mainBlockPos < macSize) {
				throw new InvalidCipherTextException("data too short");
			}
			mainBlockPos -= macSize;
			tag = new byte[macSize];
			JavaSystem.Arraycopy(mainBlock, mainBlockPos, tag, 0, macSize);
		}
		/*
		 * HASH: Process any final partial block; compute final hash value
		 */
		if (hashBlockPos > 0) {
			OCB_extend(hashBlock, hashBlockPos);
			UpdateHASH(L_Asterisk);
		}
		/*
		 * OCB-ENCRYPT/OCB-DECRYPT: Process any final partial block
		 */
		if (mainBlockPos > 0) {
			if (forEncryption) {
				OCB_extend(mainBlock, mainBlockPos);
				Xor(Checksum, mainBlock);
			}
			Xor(OffsetMAIN, L_Asterisk);
			byte[] Pad = new byte[16];
			hashCipher.ProcessBlock(OffsetMAIN, 0, Pad, 0);
			Xor(mainBlock, Pad);
			if (output.Length < (outOff + mainBlockPos)) {
				throw new OutputLengthException("Output buffer too short");
			}
			JavaSystem.Arraycopy(mainBlock, 0, output, outOff, mainBlockPos);
			if (!forEncryption) {
				OCB_extend(mainBlock, mainBlockPos);
				Xor(Checksum, mainBlock);
			}
		}
		/*
		 * OCB-ENCRYPT/OCB-DECRYPT: Compute raw tag
		 */
		Xor(Checksum, OffsetMAIN);
		Xor(Checksum, L_Dollar);
		hashCipher.ProcessBlock(Checksum, 0, Checksum, 0);
		Xor(Checksum, Sum);
		this.macBlock = new byte[macSize];
		JavaSystem.Arraycopy(Checksum, 0, macBlock, 0, macSize);
		/*
		 * Validate or append tag and reset this cipher for the next run
		 */
		int resultLen = mainBlockPos;
		if (forEncryption) {
			if (output.Length < (outOff + resultLen + macSize)) {
				throw new OutputLengthException("Output buffer too short");
			}
			// Append tag to the message
			JavaSystem.Arraycopy(macBlock, 0, output, outOff + resultLen, macSize);
			resultLen += macSize;
		}
		else {
			// Compare the tag from the message with the calculated one
			if (!Arrays.ConstantTimeAreEqual(macBlock, tag)) {
				// getMac() must not return the expected tag: it is a valid tag for the rejected input
				macBlock = null;
				throw new InvalidCipherTextException("mac check in OCB failed");
			}
		}
		Reset(false);
		return resultLen;
	}

	public virtual void Reset() {
		if (forEncryption && (mainBlockCount > 0 || mainBlockPos > 0)) {
			nonceUsed = true;
		}
		Reset(true);
	}

	private void CheckNonceUnused() {
		if (nonceUsed) {
			throw new System.InvalidOperationException("OCB cipher cannot be reused for encryption");
		}
	}

	protected virtual void Clear(byte[] bs) {
		if (bs != null) {
			Arrays.Fill(bs, unchecked((byte)(0)));
		}
	}

	protected virtual byte[] GetLSub(int n) {
		while (n >= L.Size()) {
			L.AddElement(OCB_double((byte[])L.LastElement()));
		}
		return (byte[])L.ElementAt(n);
	}

	protected virtual void ProcessHashBlock() {
		/*
		 * HASH: Process any whole blocks
		 */
		UpdateHASH(GetLSub(OCB_ntz(++hashBlockCount)));
		hashBlockPos = 0;
	}

	protected virtual void ProcessMainBlock(byte[] output, int outOff) {
		if (output.Length < (outOff + BLOCK_SIZE)) {
			throw new OutputLengthException("Output buffer too short");
		}
		/*
		 * OCB-ENCRYPT/OCB-DECRYPT: Process any whole blocks
		 */
		if (forEncryption) {
			Xor(Checksum, mainBlock);
			mainBlockPos = 0;
		}
		Xor(OffsetMAIN, GetLSub(OCB_ntz(++mainBlockCount)));
		Xor(mainBlock, OffsetMAIN);
		mainCipher.ProcessBlock(mainBlock, 0, mainBlock, 0);
		Xor(mainBlock, OffsetMAIN);
		JavaSystem.Arraycopy(mainBlock, 0, output, outOff, 16);
		if (!forEncryption) {
			Xor(Checksum, mainBlock);
			JavaSystem.Arraycopy(mainBlock, BLOCK_SIZE, mainBlock, 0, macSize);
			mainBlockPos = macSize;
		}
	}

	protected virtual void Reset(bool clearMac) {
		hashCipher.Reset();
		mainCipher.Reset();
		Clear(hashBlock);
		Clear(mainBlock);
		hashBlockPos = 0;
		mainBlockPos = 0;
		hashBlockCount = 0;
		mainBlockCount = 0;
		Clear(OffsetHASH);
		Clear(Sum);
		JavaSystem.Arraycopy(OffsetMAIN_0, 0, OffsetMAIN, 0, 16);
		Clear(Checksum);
		if (clearMac) {
			macBlock = null;
		}
		if (initialAssociatedText != null) {
			ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
		}
	}

	protected virtual void UpdateHASH(byte[] LSub) {
		Xor(OffsetHASH, LSub);
		Xor(hashBlock, OffsetHASH);
		hashCipher.ProcessBlock(hashBlock, 0, hashBlock, 0);
		Xor(Sum, hashBlock);
	}

	protected static byte[] OCB_double(byte[] block) {
		byte[] result = new byte[16];
		int carry = ShiftLeft(block, result);
		/*
		 * NOTE: This construction is an attempt at a constant-time implementation.
		 */
		result[15] = unchecked((byte)(result[15] ^ ((0x87 >>> ((1 - carry) << 3)))));
		return result;
	}

	protected static void OCB_extend(byte[] block, int pos) {
		block[pos] = unchecked((byte)(0x80));
		while (++pos < 16) {
			block[pos] = 0;
		}
	}

	protected static int OCB_ntz(long x) {
		return Longs.NumberOfTrailingZeros(x);
	}

	protected static int ShiftLeft(byte[] block, byte[] output) {
		int i = 16;
		int bit = 0;
		while (--i >= 0) {
			int b = block[i] & 0xff;
			output[i] = (byte)((b << 1) | bit);
			bit = (b >>> 7) & 1;
		}
		return bit;
	}

	protected static void Xor(byte[] block, byte[] val) {
		Bytes.XorTo(16, val, block);
	}
}
