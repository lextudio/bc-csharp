namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BasicGcmExponentiator = Org.BouncyCastle.Crypto.Modes.Gcm.BasicGcmExponentiator;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using GcmUtilities = Org.BouncyCastle.Crypto.Modes.Gcm.GcmUtilities;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IGcmExponentiator = Org.BouncyCastle.Crypto.Modes.Gcm.IGcmExponentiator;
using IGcmMultiplier = Org.BouncyCastle.Crypto.Modes.Gcm.IGcmMultiplier;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using Tables4kGcmMultiplier = Org.BouncyCastle.Crypto.Modes.Gcm.Tables4kGcmMultiplier;

/// <summary>
/// Implements the Galois/Counter mode (GCM) detailed in
/// NIST Special Publication 800-38D.
/// </summary>
public partial class GcmBlockCipher : IGcmModeCipher {
	private const int BLOCK_SIZE = 16;

	// not final due to a compiler bug
	private IBlockCipher cipher;

	private IGcmMultiplier multiplier;

	private IGcmExponentiator exp;

	// These fields are set by init and not modified by processing
	private bool forEncryption;

	private bool initialised;

	private int macSize;

	private byte[] lastKey;

	private byte[] nonce;

	private byte[] initialAssociatedText;

	private byte[] H;

	private byte[] J0;

	// These fields are modified during processing
	// The CTR output buffer is cleared before each processing call returns, including on failure.
	private readonly byte[] ctrBlock = new byte[BLOCK_SIZE];

	private byte[] bufBlock;

	private byte[] macBlock;

	private byte[] S;

	private byte[] S_at;

	private byte[] S_atPre;

	private byte[] counter;

	private int blocksRemaining;

	private int bufOff;

	private long totalLength;

	private byte[] atBlock;

	private int atBlockPos;

	private long atLength;

	private long atLengthPre;

	/// <summary>Return a new GCM mode cipher based on the passed in base cipher</summary>
	/// <param name="cipher">the base cipher for the GCM mode.</param>
	public static IGcmModeCipher NewInstance(IBlockCipher cipher) {
		return new GcmBlockCipher(cipher);
	}

	/// <summary>Return a new GCM mode cipher based on the passed in base cipher and multiplier.</summary>
	/// <param name="cipher">the base cipher for the GCM mode.</param>
	/// <param name="m">the GCM multiplier to use.</param>
	public static IGcmModeCipher NewInstance(IBlockCipher cipher, IGcmMultiplier m) {
		return new GcmBlockCipher(cipher, m);
	}

	/// <summary>Base constructor - GCM mode over base cipher c.</summary>
	/// <param name="c">the base cipher.</param>
	/// <remarks>Deprecated. use the GCMBlockCipher.newInstance() static method.</remarks>
	public GcmBlockCipher(IBlockCipher c) : this(c, null) {
	}

	/// <summary>Base constructor - GCM mode over base cipher c over base multiplier m.</summary>
	/// <param name="c">the base cipher.</param>
	/// <param name="m">the GCM multiplier to use.</param>
	/// <remarks>Deprecated. use the CBCBlockCipher.newInstance() static method.</remarks>
	public GcmBlockCipher(IBlockCipher c, IGcmMultiplier m) {
		if (c.GetBlockSize() != BLOCK_SIZE) {
			throw new System.ArgumentException("cipher required with a block size of " + BLOCK_SIZE + ".");
		}
		if (m == null) {
			m = new Tables4kGcmMultiplier();
		}
		this.cipher = c;
		this.multiplier = m;
	}

	public virtual IBlockCipher UnderlyingCipher {
		get {
			return cipher;
		}
	}

	public virtual string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/GCM";
		}
	}

	/// <summary>
	/// NOTE: MAC sizes from 32 bits to 128 bits (must be a multiple of 8) are supported. The default is 128 bits.
	/// Sizes less than 96 are not recommended, but are supported for specialized applications.
	/// </summary>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		this.macBlock = null;
		// a refused or failed init must leave the cipher unusable, not armed with the previous key and nonce
		this.initialised = false;
		KeyParameter keyParameter = null;
		byte[] newNonce = null;
		if (@params is AeadParameters) {
			AeadParameters aeadParameters = (AeadParameters)@params;
			int macSizeBits = aeadParameters.MacSize;
			if (macSizeBits < 32 || macSizeBits > 128 || macSizeBits % 8 != 0) {
				throw new System.ArgumentException("Invalid value for MAC size: " + macSizeBits);
			}
			newNonce = aeadParameters.Nonce;
			initialAssociatedText = aeadParameters.AssociatedText;
			macSize = macSizeBits / 8;
			keyParameter = aeadParameters.Key;
		}
		else if (@params is ParametersWithIV) {
			ParametersWithIV withIV = (ParametersWithIV)@params;
			newNonce = withIV.IV;
			initialAssociatedText = null;
			macSize = 16;
			ICipherParameters innerParameters = withIV.Parameters;
			if (innerParameters != null) {
				if (!(innerParameters is KeyParameter)) {
					throw new System.ArgumentException("invalid parameters passed to GCM");
				}
				keyParameter = (KeyParameter)innerParameters;
			}
		}
		else {
			throw new System.ArgumentException("invalid parameters passed to GCM");
		}
		int bufLength = forEncryption ? BLOCK_SIZE : (BLOCK_SIZE + macSize);
		this.bufBlock = new byte[bufLength];
		if (newNonce == null || newNonce.Length < 1) {
			throw new System.ArgumentException("IV must be at least 1 byte");
		}
		if (forEncryption) {
			if (nonce != null && Arrays.AreEqual(nonce, newNonce)) {
				if (keyParameter == null) {
					throw new System.ArgumentException("cannot reuse nonce for GCM encryption");
				}
				if (lastKey != null && Arrays.ConstantTimeAreEqual(lastKey, keyParameter.Key)) {
					throw new System.ArgumentException("cannot reuse nonce for GCM encryption");
				}
			}
		}
		// TODO Restrict macSize to 16 if nonce length not 12?
		// Cipher always used in forward mode
		// if keyParam is null we're reusing the last key.
		if (keyParameter != null) {
			cipher.Init(true, keyParameter);
			this.H = new byte[BLOCK_SIZE];
			cipher.ProcessBlock(H, 0, H, 0);
			// GCMMultiplier tables don't change unless the key changes (and are expensive to init)
			multiplier.Init(H);
			exp = null;
		}
		else if (this.H == null) {
			throw new System.ArgumentException("Key must be specified in initial init");
		}
		// only an init that has succeeded is remembered for the nonce-reuse check
		nonce = newNonce;
		if (keyParameter != null) {
			lastKey = keyParameter.Key;
		}
		this.J0 = new byte[BLOCK_SIZE];
		if (nonce.Length == 12) {
			JavaSystem.Arraycopy(nonce, 0, J0, 0, nonce.Length);
			this.J0[BLOCK_SIZE - 1] = 0x01;
		}
		else {
			GHASH(J0, nonce, nonce.Length);
			byte[] X = new byte[BLOCK_SIZE];
			Pack.LongToBigEndian((long)nonce.Length * 8, X, 8);
			GHASHBlock(J0, X);
		}
		this.S = new byte[BLOCK_SIZE];
		this.S_at = new byte[BLOCK_SIZE];
		this.S_atPre = new byte[BLOCK_SIZE];
		this.atBlock = new byte[BLOCK_SIZE];
		this.atBlockPos = 0;
		this.atLength = 0;
		this.atLengthPre = 0;
		this.counter = Arrays.Clone(J0);
		this.blocksRemaining = -2;
		// page 8, len(P) <= 2^39 - 256, 1 block used by tag but done on J0
		this.bufOff = 0;
		this.totalLength = 0;
		this.initialised = true;
		if (initialAssociatedText != null) {
			ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
		}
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
		int totalData = len + bufOff;
		if (forEncryption) {
			return totalData + macSize;
		}
		return totalData < macSize ? 0 : totalData - macSize;
	}

	public virtual int GetUpdateOutputSize(int len) {
		int totalData = len + bufOff;
		if (!forEncryption) {
			if (totalData < macSize) {
				return 0;
			}
			totalData -= macSize;
		}
		return totalData - totalData % BLOCK_SIZE;
	}

	public virtual void ProcessAadByte(byte @in) {
		CheckStatus();
		atBlock[atBlockPos] = @in;
		if (++atBlockPos == BLOCK_SIZE) {
			// Hash each block as it fills
			GHASHBlock(S_at, atBlock);
			atBlockPos = 0;
			atLength += BLOCK_SIZE;
		}
	}

	public virtual void ProcessAadBytes(byte[] @in, int inOff, int len) {
		CheckStatus();
		if (atBlockPos > 0) {
			int available = BLOCK_SIZE - atBlockPos;
			if (len < available) {
				JavaSystem.Arraycopy(@in, inOff, atBlock, atBlockPos, len);
				atBlockPos += len;
				return;
			}
			JavaSystem.Arraycopy(@in, inOff, atBlock, atBlockPos, available);
			GHASHBlock(S_at, atBlock);
			atLength += BLOCK_SIZE;
			inOff += available;
			len -= available;
			//atBlockPos = 0;
		}
		int inLimit = inOff + len - BLOCK_SIZE;
		while (inOff <= inLimit) {
			GHASHBlock(S_at, @in, inOff);
			atLength += BLOCK_SIZE;
			inOff += BLOCK_SIZE;
		}
		atBlockPos = BLOCK_SIZE + inLimit - inOff;
		JavaSystem.Arraycopy(@in, inOff, atBlock, 0, atBlockPos);
	}

	private void InitCipher() {
		if (atLength > 0) {
			JavaSystem.Arraycopy(S_at, 0, S_atPre, 0, BLOCK_SIZE);
			atLengthPre = atLength;
		}
		// Finish hash for partial AAD block
		if (atBlockPos > 0) {
			GHASHPartial(S_atPre, atBlock, 0, atBlockPos);
			atLengthPre += atBlockPos;
		}
		if (atLengthPre > 0) {
			JavaSystem.Arraycopy(S_atPre, 0, S, 0, BLOCK_SIZE);
		}
	}

	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		CheckStatus();
		bufBlock[bufOff] = @in;
		if (++bufOff == bufBlock.Length) {
			try {
				if (forEncryption) {
					EncryptBlock(bufBlock, 0, @out, outOff);
					bufOff = 0;
				}
				else {
					DecryptBlock(bufBlock, 0, @out, outOff);
					JavaSystem.Arraycopy(bufBlock, BLOCK_SIZE, bufBlock, 0, macSize);
					bufOff = macSize;
				}
				return BLOCK_SIZE;
			}
			finally {
				Arrays.Fill(ctrBlock, unchecked((byte)(0)));
			}
		}
		return 0;
	}

	public virtual int ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		CheckStatus();
		if ((@in.Length - inOff) < len) {
			throw new DataLengthException("Input buffer too short");
		}
		if (@in == @out && Arrays.SegmentsOverlap(inOff, len, outOff, GetUpdateOutputSize(len))) {
			@in = new byte[len];
			JavaSystem.Arraycopy(@out, inOff, @in, 0, len);
			inOff = 0;
		}
		try {
			return ProcessBytesInternal(@in, inOff, len, @out, outOff);
		}
		finally {
			Arrays.Fill(ctrBlock, unchecked((byte)(0)));
		}
	}

	private int ProcessBytesInternal(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		int resultLen = 0;
		if (forEncryption) {
			if (bufOff > 0) {
				int available = BLOCK_SIZE - bufOff;
				if (len < available) {
					JavaSystem.Arraycopy(@in, inOff, bufBlock, bufOff, len);
					bufOff += len;
					return 0;
				}
				JavaSystem.Arraycopy(@in, inOff, bufBlock, bufOff, available);
				EncryptBlock(bufBlock, 0, @out, outOff);
				inOff += available;
				len -= available;
				resultLen = BLOCK_SIZE;
				//bufOff = 0;
			}
			int inLimit = inOff + len - BLOCK_SIZE;
			while (inOff <= inLimit) {
				EncryptBlock(@in, inOff, @out, outOff + resultLen);
				inOff += BLOCK_SIZE;
				resultLen += BLOCK_SIZE;
			}
			bufOff = BLOCK_SIZE + inLimit - inOff;
			JavaSystem.Arraycopy(@in, inOff, bufBlock, 0, bufOff);
		}
		else {
			int available = bufBlock.Length - bufOff;
			if (len < available) {
				JavaSystem.Arraycopy(@in, inOff, bufBlock, bufOff, len);
				bufOff += len;
				return 0;
			}
			if (bufOff >= BLOCK_SIZE) {
				DecryptBlock(bufBlock, 0, @out, outOff);
				JavaSystem.Arraycopy(bufBlock, BLOCK_SIZE, bufBlock, 0, bufOff -= BLOCK_SIZE);
				resultLen = BLOCK_SIZE;
				available += BLOCK_SIZE;
				if (len < available) {
					JavaSystem.Arraycopy(@in, inOff, bufBlock, bufOff, len);
					bufOff += len;
					return resultLen;
				}
			}
			int inLimit = inOff + len - bufBlock.Length;
			available = BLOCK_SIZE - bufOff;
			JavaSystem.Arraycopy(@in, inOff, bufBlock, bufOff, available);
			DecryptBlock(bufBlock, 0, @out, outOff + resultLen);
			inOff += available;
			resultLen += BLOCK_SIZE;
			//bufOff = 0;
			while (inOff <= inLimit) {
				DecryptBlock(@in, inOff, @out, outOff + resultLen);
				inOff += BLOCK_SIZE;
				resultLen += BLOCK_SIZE;
			}
			bufOff = bufBlock.Length + inLimit - inOff;
			JavaSystem.Arraycopy(@in, inOff, bufBlock, 0, bufOff);
		}
		return resultLen;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		CheckStatus();
		try {
			return DoFinalInternal(@out, outOff);
		}
		finally {
			Arrays.Fill(ctrBlock, unchecked((byte)(0)));
		}
	}

	private int DoFinalInternal(byte[] @out, int outOff) {
		if (totalLength == 0) {
			InitCipher();
		}
		int extra = bufOff;
		if (forEncryption) {
			if ((@out.Length - outOff) < (extra + macSize)) {
				throw new OutputLengthException("Output buffer too short");
			}
		}
		else {
			if (extra < macSize) {
				throw new InvalidCipherTextException("data too short");
			}
			extra -= macSize;
			if ((@out.Length - outOff) < extra) {
				throw new OutputLengthException("Output buffer too short");
			}
		}
		if (extra > 0) {
			ProcessPartial(bufBlock, 0, extra, @out, outOff);
		}
		atLength += atBlockPos;
		if (atLength > atLengthPre) {
			/*
			 *  Some AAD was sent after the cipher started. We determine the difference b/w the hash value
			 *  we actually used when the cipher started (S_atPre) and the final hash value calculated (S_at).
			 *  Then we carry this difference forward by multiplying by H^c, where c is the number of (full or
			 *  partial) cipher-text blocks produced, and adjust the current hash.
			 */
			// Finish hash for partial AAD block
			if (atBlockPos > 0) {
				GHASHPartial(S_at, atBlock, 0, atBlockPos);
			}
			// Find the difference between the AAD hashes
			if (atLengthPre > 0) {
				GcmUtilities.Xor(S_at, S_atPre);
			}
			// Number of cipher-text blocks produced
			long c = ((totalLength * 8) + 127) >>> 7;
			// Calculate the adjustment factor
			byte[] H_c = new byte[16];
			if (exp == null) {
				exp = new BasicGcmExponentiator();
				exp.Init(H);
			}
			exp.ExponentiateX(c, H_c);
			// Carry the difference forward
			GcmUtilities.Multiply(S_at, H_c);
			// Adjust the current hash
			GcmUtilities.Xor(S, S_at);
		}
		// Final gHASH
		byte[] X = new byte[BLOCK_SIZE];
		Pack.LongToBigEndian(atLength * 8, X, 0);
		Pack.LongToBigEndian(totalLength * 8, X, 8);
		GHASHBlock(S, X);
		// T = MSBt(GCTRk(J0,S))
		byte[] tag = new byte[BLOCK_SIZE];
		cipher.ProcessBlock(J0, 0, tag, 0);
		GcmUtilities.Xor(tag, S);
		int resultLen = extra;
		// We place into macBlock our calculated value for T
		this.macBlock = new byte[macSize];
		JavaSystem.Arraycopy(tag, 0, macBlock, 0, macSize);
		if (forEncryption) {
			// Append T to the message
			JavaSystem.Arraycopy(macBlock, 0, @out, outOff + bufOff, macSize);
			resultLen += macSize;
		}
		else {
			// Retrieve the T value from the message and compare to calculated one
			byte[] msgMac = new byte[macSize];
			JavaSystem.Arraycopy(bufBlock, extra, msgMac, 0, macSize);
			if (!Arrays.ConstantTimeAreEqual(this.macBlock, msgMac)) {
				// getMac() must not return the expected tag: it is a valid tag for the rejected input
				this.macBlock = null;
				throw new InvalidCipherTextException("mac check in GCM failed");
			}
		}
		Reset(false);
		return resultLen;
	}

	public virtual void Reset() {
		Reset(true);
	}

	private void Reset(bool clearMac) {
		cipher.Reset();
		// note: we do not reset the nonce.
		S = new byte[BLOCK_SIZE];
		S_at = new byte[BLOCK_SIZE];
		S_atPre = new byte[BLOCK_SIZE];
		atBlock = new byte[BLOCK_SIZE];
		atBlockPos = 0;
		atLength = 0;
		atLengthPre = 0;
		counter = Arrays.Clone(J0);
		blocksRemaining = -2;
		bufOff = 0;
		totalLength = 0;
		if (bufBlock != null) {
			Arrays.Fill(bufBlock, unchecked((byte)(0)));
		}
		if (clearMac) {
			macBlock = null;
		}
		if (forEncryption) {
			initialised = false;
		}
		else {
			if (initialAssociatedText != null) {
				ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
			}
		}
	}

	private void DecryptBlock(byte[] buf, int bufOff, byte[] @out, int outOff) {
		if ((@out.Length - outOff) < BLOCK_SIZE) {
			throw new OutputLengthException("Output buffer too short");
		}
		if (totalLength == 0) {
			InitCipher();
		}
		GetNextCTRBlock(ctrBlock);
		GHASHBlock(S, buf, bufOff);
		GcmUtilities.Xor(ctrBlock, 0, buf, bufOff, @out, outOff);
		totalLength += BLOCK_SIZE;
	}

	private void EncryptBlock(byte[] buf, int bufOff, byte[] @out, int outOff) {
		if ((@out.Length - outOff) < BLOCK_SIZE) {
			throw new OutputLengthException("Output buffer too short");
		}
		if (totalLength == 0) {
			InitCipher();
		}
		GetNextCTRBlock(ctrBlock);
		GcmUtilities.Xor(ctrBlock, buf, bufOff);
		GHASHBlock(S, ctrBlock);
		JavaSystem.Arraycopy(ctrBlock, 0, @out, outOff, BLOCK_SIZE);
		totalLength += BLOCK_SIZE;
	}

	private void ProcessPartial(byte[] buf, int off, int len, byte[] @out, int outOff) {
		GetNextCTRBlock(ctrBlock);
		if (forEncryption) {
			GcmUtilities.Xor(buf, off, ctrBlock, 0, len);
			GHASHPartial(S, buf, off, len);
		}
		else {
			GHASHPartial(S, buf, off, len);
			GcmUtilities.Xor(buf, off, ctrBlock, 0, len);
		}
		JavaSystem.Arraycopy(buf, off, @out, outOff, len);
		totalLength += len;
	}

	private void GHASH(byte[] Y, byte[] b, int len) {
		for (int pos = 0; pos < len; pos += BLOCK_SIZE) {
			int num = JavaMath.Min(len - pos, BLOCK_SIZE);
			GHASHPartial(Y, b, pos, num);
		}
	}

	private void GHASHBlock(byte[] Y, byte[] b) {
		GcmUtilities.Xor(Y, b);
		multiplier.MultiplyH(Y);
	}

	private void GHASHBlock(byte[] Y, byte[] b, int off) {
		GcmUtilities.Xor(Y, b, off);
		multiplier.MultiplyH(Y);
	}

	private void GHASHPartial(byte[] Y, byte[] b, int off, int len) {
		GcmUtilities.Xor(Y, b, off, len);
		multiplier.MultiplyH(Y);
	}

	private void GetNextCTRBlock(byte[] block) {
		if (blocksRemaining == 0) {
			throw new System.InvalidOperationException("Attempt to process too many blocks");
		}
		blocksRemaining--;
		int c = 1;
		c += counter[15] & 0xFF;
		counter[15] = (byte)c;
		c >>>= 8;
		c += counter[14] & 0xFF;
		counter[14] = (byte)c;
		c >>>= 8;
		c += counter[13] & 0xFF;
		counter[13] = (byte)c;
		c >>>= 8;
		c += counter[12] & 0xFF;
		counter[12] = (byte)c;
		cipher.ProcessBlock(counter, 0, block, 0);
	}

	private void CheckStatus() {
		if (!initialised) {
			if (forEncryption) {
				throw new System.InvalidOperationException("GCM cipher cannot be reused for encryption");
			}
			throw new System.InvalidOperationException("GCM cipher needs to be initialised");
		}
	}
}
