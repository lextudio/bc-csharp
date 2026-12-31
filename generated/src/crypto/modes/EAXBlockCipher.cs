namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CMac = Org.BouncyCastle.Crypto.Macs.CMac;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// A Two-Pass Authenticated-Encryption Scheme Optimized for Simplicity and
/// Efficiency - by M. Bellare, P. Rogaway, D. Wagner.
///
/// https://www.cs.ucdavis.edu/~rogaway/papers/eax.pdf
///
/// EAX is an AEAD scheme based on CTR and OMAC1/CMAC, that uses a single block
/// cipher to encrypt and authenticate data. It's on-line (the length of a
/// message isn't needed to begin processing it), has good performances, it's
/// simple and provably secure (provided the underlying block cipher is secure).
///
/// Of course, this implementations is NOT thread-safe.
/// </summary>
public partial class EaxBlockCipher : IAeadBlockCipher {
	private const byte nTAG = 0x0;

	private const byte hTAG = 0x1;

	private const byte cTAG = 0x2;

	private ICtrModeCipher cipher;

	private bool forEncryption;

	private int blockSize;

	private IMac mac;

	private byte[] nonceMac;

	private byte[] associatedTextMac;

	private byte[] macBlock;

	private int macSize;

	private byte[] bufBlock;

	private int bufOff;

	private bool cipherInitialized;

	// set by an encryption doFinal, or a reset() after message data; cleared only by init
	private bool nonceUsed;

	private byte[] initialAssociatedText;

	// Previous (nonce, key) seen on init(true, ...) - used only to reject nonce reuse for encryption.
	private byte[] lastNonce;

	private byte[] lastKey;

	/// <summary>Constructor that accepts an instance of a block cipher engine.</summary>
	/// <param name="cipher">the engine to use</param>
	public EaxBlockCipher(IBlockCipher cipher) {
		blockSize = cipher.GetBlockSize();
		mac = new CMac(cipher);
		macBlock = new byte[blockSize];
		associatedTextMac = new byte[mac.GetMacSize()];
		nonceMac = new byte[mac.GetMacSize()];
		this.cipher = SicBlockCipher.NewInstance(cipher);
	}

	public virtual string AlgorithmName {
		get {
			return cipher.GetUnderlyingCipher().AlgorithmName + "/EAX";
		}
	}

	public virtual IBlockCipher UnderlyingCipher {
		get {
			return cipher.GetUnderlyingCipher();
		}
	}

	public virtual int GetBlockSize() {
		return cipher.GetBlockSize();
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		byte[] nonce;
		ICipherParameters keyParam;
		if (@params is AeadParameters) {
			AeadParameters param = (AeadParameters)@params;
			nonce = param.Nonce;
			initialAssociatedText = param.AssociatedText;
			macSize = GetMacSize(param.MacSize, blockSize);
			keyParam = param.Key;
		}
		else if (@params is ParametersWithIV) {
			ParametersWithIV param = (ParametersWithIV)@params;
			nonce = param.IV;
			initialAssociatedText = null;
			macSize = GetMacSize((mac.GetMacSize() / 2) * 8, blockSize);
			keyParam = param.Parameters;
		}
		else {
			throw new System.ArgumentException("invalid parameters passed to EAX");
		}
		// RFC 5116 sec. 2.1 requires every nonce passed to an AEAD encryption operation to be
		// distinct for a given key; reuse is catastrophic (here CTR keystream reuse plus a forgeable
		// OMAC). That standard places the obligation on the caller, so this guard enforces it
		// defensively, mirroring GCMBlockCipher / KGCMBlockCipher. A null key parameter (explicit
		// key re-use, supported by the underlying CMac) combined with a repeated nonce is also
		// caught. A fresh nonce or key, or init for decryption, are unaffected; reuse without a new
		// init is refused separately (nonceUsed).
		if (forEncryption && lastNonce != null && Arrays.AreEqual(lastNonce, nonce)) {
			if (keyParam == null) {
				throw new System.ArgumentException("cannot reuse nonce for EAX encryption");
			}
			if (keyParam is KeyParameter && Arrays.AreEqual(lastKey, ((KeyParameter)keyParam).Key)) {
				throw new System.ArgumentException("cannot reuse nonce for EAX encryption");
			}
		}
		lastNonce = nonce;
		if (keyParam is KeyParameter) {
			lastKey = ((KeyParameter)keyParam).Key;
		}
		bufBlock = new byte[forEncryption ? blockSize : (blockSize + macSize)];
		byte[] tag = new byte[blockSize];
		// Key reuse implemented in CBC mode of underlying CMac
		mac.Init(keyParam);
		tag[blockSize - 1] = nTAG;
		mac.BlockUpdate(tag, 0, blockSize);
		mac.BlockUpdate(nonce, 0, nonce.Length);
		mac.DoFinal(nonceMac, 0);
		// Same BlockCipher underlies this and the mac, so reuse last key on cipher
		cipher.Init(true, new ParametersWithIV(keyParam, nonceMac));
		Reset();
		nonceUsed = false;
	}

	private void InitCipher() {
		if (cipherInitialized) {
			return;
		}
		cipherInitialized = true;
		mac.DoFinal(associatedTextMac, 0);
		byte[] tag = new byte[blockSize];
		tag[blockSize - 1] = cTAG;
		mac.BlockUpdate(tag, 0, blockSize);
	}

	private void CheckNonceUnused() {
		if (nonceUsed) {
			throw new System.InvalidOperationException("EAX cipher cannot be reused for encryption");
		}
	}

	private void CalculateMac() {
		byte[] outC = new byte[blockSize];
		mac.DoFinal(outC, 0);
		for (int i = 0; i < macBlock.Length; i++) {
			macBlock[i] = (byte)((sbyte)nonceMac[i] ^ (sbyte)associatedTextMac[i] ^ (sbyte)outC[i]);
		}
	}

	public virtual void Reset() {
		if (forEncryption && cipherInitialized) {
			nonceUsed = true;
		}
		Reset(true);
	}

	private void Reset(bool clearMac) {
		cipher.Reset();
		// TODO Redundant since the mac will reset it?
		mac.Reset();
		bufOff = 0;
		Arrays.Fill(bufBlock, unchecked((byte)(0)));
		if (clearMac) {
			Arrays.Fill(macBlock, unchecked((byte)(0)));
		}
		byte[] tag = new byte[blockSize];
		tag[blockSize - 1] = hTAG;
		mac.BlockUpdate(tag, 0, blockSize);
		cipherInitialized = false;
		if (initialAssociatedText != null) {
			ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
		}
	}

	public virtual void ProcessAadByte(byte @in) {
		if (cipherInitialized) {
			throw new System.InvalidOperationException("AAD data cannot be added after encryption/decryption processing has begun.");
		}
		mac.Update(@in);
	}

	public virtual void ProcessAadBytes(byte[] @in, int inOff, int len) {
		if (cipherInitialized) {
			throw new System.InvalidOperationException("AAD data cannot be added after encryption/decryption processing has begun.");
		}
		mac.BlockUpdate(@in, inOff, len);
	}

	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		CheckNonceUnused();
		InitCipher();
		return Process(@in, @out, outOff);
	}

	public virtual int ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		CheckNonceUnused();
		InitCipher();
		if (@in.Length < (inOff + len)) {
			throw new DataLengthException("Input buffer too short");
		}
		if (@in == @out && Arrays.SegmentsOverlap(inOff, len, outOff, GetUpdateOutputSize(len))) {
			@in = new byte[len];
			JavaSystem.Arraycopy(@out, inOff, @in, 0, len);
			inOff = 0;
		}
		int resultLen = 0;
		for (int i = 0; i != len; i++) {
			resultLen += Process(@in[inOff + i], @out, outOff + resultLen);
		}
		return resultLen;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		CheckNonceUnused();
		InitCipher();
		int extra = bufOff;
		if (!forEncryption && extra < macSize) {
			throw new InvalidCipherTextException("data too short");
		}
		if (@out.Length - outOff < extra + (forEncryption ? macSize : -macSize)) {
			throw new OutputLengthException("Output buffer too short");
		}
		byte[] tmp = new byte[bufBlock.Length];
		bufOff = 0;
		if (forEncryption) {
			if (@out.Length < (outOff + extra + macSize)) {
				throw new OutputLengthException("Output buffer too short");
			}
			nonceUsed = true;
			cipher.ProcessBlock(bufBlock, 0, tmp, 0);
			JavaSystem.Arraycopy(tmp, 0, @out, outOff, extra);
			mac.BlockUpdate(tmp, 0, extra);
			CalculateMac();
			JavaSystem.Arraycopy(macBlock, 0, @out, outOff + extra, macSize);
			Reset(false);
			return extra + macSize;
		}
		else {
			if (extra < macSize) {
				throw new InvalidCipherTextException("data too short");
			}
			if (@out.Length < (outOff + extra - macSize)) {
				throw new OutputLengthException("Output buffer too short");
			}
			if (extra > macSize) {
				mac.BlockUpdate(bufBlock, 0, extra - macSize);
				cipher.ProcessBlock(bufBlock, 0, tmp, 0);
				JavaSystem.Arraycopy(tmp, 0, @out, outOff, extra - macSize);
			}
			CalculateMac();
			if (!VerifyMac(bufBlock, extra - macSize)) {
				// getMac() must not return the expected tag: it is a valid tag for the rejected input
				Arrays.Clear(macBlock);
				throw new InvalidCipherTextException("mac check in EAX failed");
			}
			Reset(false);
			return extra - macSize;
		}
	}

	public virtual byte[] Mac {
		get {
			byte[] mac = new byte[macSize];
			JavaSystem.Arraycopy(macBlock, 0, mac, 0, macSize);
			return mac;
		}
	}

	public virtual int GetUpdateOutputSize(int len) {
		int totalData = len + bufOff;
		if (!forEncryption) {
			if (totalData < macSize) {
				return 0;
			}
			totalData -= macSize;
		}
		return totalData - totalData % blockSize;
	}

	public virtual int GetOutputSize(int len) {
		int totalData = len + bufOff;
		if (forEncryption) {
			return totalData + macSize;
		}
		return totalData < macSize ? 0 : totalData - macSize;
	}

	private int Process(byte b, byte[] @out, int outOff) {
		bufBlock[bufOff++] = b;
		if (bufOff == bufBlock.Length) {
			if (@out.Length < (outOff + blockSize)) {
				throw new OutputLengthException("Output buffer is too short");
			}
			// TODO Could move the processByte(s) calls to here
			//            initCipher();
			int size;
			if (forEncryption) {
				size = cipher.ProcessBlock(bufBlock, 0, @out, outOff);
				mac.BlockUpdate(@out, outOff, blockSize);
			}
			else {
				mac.BlockUpdate(bufBlock, 0, blockSize);
				size = cipher.ProcessBlock(bufBlock, 0, @out, outOff);
			}
			bufOff = 0;
			if (!forEncryption) {
				JavaSystem.Arraycopy(bufBlock, blockSize, bufBlock, 0, macSize);
				bufOff = macSize;
			}
			return size;
		}
		return 0;
	}

	private bool VerifyMac(byte[] mac, int off) {
		int nonEqual = 0;
		for (int i = 0; i < macSize; i++) {
			nonEqual |= ((sbyte)macBlock[i] ^ (sbyte)mac[off + i]);
		}
		return nonEqual == 0;
	}

	private static int GetMacSize(int requestedMacBits, int blockSize) {
		if (requestedMacBits < 32 || requestedMacBits > blockSize * 8 || 0 != (requestedMacBits & 7)) {
			throw new System.ArgumentException("Invalid value for MAC size: " + requestedMacBits);
		}
		return requestedMacBits >>> 3;
	}
}
