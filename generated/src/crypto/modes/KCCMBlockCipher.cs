namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>Implementation of DSTU7624 CCM mode.</summary>
/// <remarks>
/// Partial-block / interop caveat: messages whose length is not a multiple of the
/// underlying block size are handled following the generic CCM construction
/// (NIST SP 800-38C / RFC 3610): the CBC-MAC zero-pads the trailing partial block and the
/// counter (gamma) keystream is truncated for the trailing partial block. DSTU 7624:2014
/// does not publish a partial-block CCM test vector, so this behaviour is verified by
/// round-trip self-consistency only and has not been confirmed against an independent
/// conformant DSTU 7624 implementation. Callers requiring guaranteed interoperability with
/// other DSTU 7624 CCM implementations should restrict input to whole blocks until such a
/// vector is available. See github #287.
/// </remarks>
public partial class KCcmBlockCipher : IAeadBlockCipher {
	private const int BYTES_IN_INT = 4;

	private const int BITS_IN_BYTE = 8;

	private IBlockCipher engine;

	private int macSize;

	private bool forEncryption;

	private byte[] initialAssociatedText;

	private byte[] mac;

	private byte[] macBlock;

	private byte[] nonce;

	// Previous key seen on init(true, ...) - used with nonce only to reject nonce reuse for encryption.
	private byte[] lastKey;

	// set once an encryption has used the current key and nonce, cleared only by init
	private bool nonceUsed;

	private byte[] G1;

	private byte[] buffer;

	private byte[] s;

	private byte[] counter;

	private KCcmBlockCipher.ExposedByteArrayOutputStream associatedText = new KCcmBlockCipher.ExposedByteArrayOutputStream();

	private KCcmBlockCipher.ExposedByteArrayOutputStream data = new KCcmBlockCipher.ExposedByteArrayOutputStream();

	private int Nb_ = 4;

	private void SetNb(int Nb) {
		if (Nb == 4 || Nb == 6 || Nb == 8) {
			Nb_ = Nb;
		}
		else {
			throw new System.ArgumentException("Nb = 4 is recommended by DSTU7624 but can be changed to only 6 or 8 in this implementation");
		}
	}

	/// <summary>Base constructor. Nb value is set to 4.</summary>
	/// <param name="engine">base cipher to use under CCM.</param>
	public KCcmBlockCipher(IBlockCipher engine) : this(engine, 4) {
	}

	/// <summary>Constructor allowing Nb configuration.</summary>
	/// <param name="engine">base cipher to use under CCM.</param>
	/// <param name="nB">Nb value to use.</param>
	/// <remarks>
	/// Nb is a parameter specified in CCM mode of DSTU7624 standard.
	/// This parameter specifies maximum possible length of input. It should
	/// be calculated as follows: Nb = 1/8 * (-3 + log[2]Nmax) + 1,
	/// where Nmax - length of input message in bits. For practical reasons
	/// Nmax usually less than 4Gb, e.g. for Nmax = 2^32 - 1, Nb = 4.
	/// </remarks>
	public KCcmBlockCipher(IBlockCipher engine, int nB) {
		this.engine = engine;
		this.macSize = engine.GetBlockSize();
		this.nonce = new byte[engine.GetBlockSize()];
		this.initialAssociatedText = new byte[engine.GetBlockSize()];
		this.mac = new byte[engine.GetBlockSize()];
		this.macBlock = new byte[engine.GetBlockSize()];
		this.G1 = new byte[engine.GetBlockSize()];
		this.buffer = new byte[engine.GetBlockSize()];
		this.s = new byte[engine.GetBlockSize()];
		this.counter = new byte[engine.GetBlockSize()];
		SetNb(nB);
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		KeyParameter keyParameter = null;
		byte[] newNonce;
		if (@params is AeadParameters) {
			AeadParameters aeadParameters = (AeadParameters)@params;
			int macSizeInBits = aeadParameters.MacSize;
			if (!IsValidMacSize(macSizeInBits)) {
				throw new System.ArgumentException("Invalid mac size specified");
			}
			newNonce = aeadParameters.Nonce;
			macSize = macSizeInBits / BITS_IN_BYTE;
			initialAssociatedText = aeadParameters.AssociatedText;
			keyParameter = aeadParameters.Key;
		}
		else if (@params is ParametersWithIV) {
			ParametersWithIV withIV = (ParametersWithIV)@params;
			newNonce = withIV.IV;
			macSize = engine.GetBlockSize();
			// use default blockSize for MAC if it is not specified
			initialAssociatedText = null;
			ICipherParameters innerParameters = withIV.Parameters;
			if (innerParameters != null) {
				if (!(innerParameters is KeyParameter)) {
					throw new System.ArgumentException("invalid parameters passed to KCCM");
				}
				keyParameter = (KeyParameter)innerParameters;
			}
		}
		else {
			throw new System.ArgumentException("invalid parameters passed to KCCM");
		}
		// The nonce is zero-extended to one block; a longer one cannot be placed in G1.
		if (newNonce.Length > engine.GetBlockSize()) {
			throw new System.ArgumentException("KCCM nonce must be at most " + engine.GetBlockSize() + " bytes");
		}
		if (newNonce.Length < engine.GetBlockSize()) {
			byte[] tmp = new byte[engine.GetBlockSize()];
			JavaSystem.Arraycopy(newNonce, 0, tmp, 0, newNonce.Length);
			newNonce = tmp;
		}
		// RFC 5116 sec. 2.1 requires a distinct nonce per AEAD encryption under a given key; the
		// DSTU 7624 CCM construction inherits this CCM rule (cf. NIST SP 800-38C), and reuse is
		// catastrophic (CTR keystream reuse plus a forgeable CBC-MAC). That obligation is the
		// caller's, so this guard enforces it defensively, mirroring KGCMBlockCipher /
		// GCMBlockCipher. A fresh nonce or key, or init for decryption, are unaffected; reuse without
		// a new init is refused separately (nonceUsed).
		if (forEncryption) {
			if (nonce != null && Arrays.AreEqual(nonce, newNonce)) {
				if (keyParameter == null) {
					throw new System.ArgumentException("cannot reuse nonce for KCCM encryption");
				}
				if (lastKey != null && Arrays.ConstantTimeAreEqual(lastKey, keyParameter.Key)) {
					throw new System.ArgumentException("cannot reuse nonce for KCCM encryption");
				}
			}
		}
		nonce = newNonce;
		if (keyParameter != null) {
			lastKey = keyParameter.Key;
		}
		this.mac = new byte[macSize];
		this.forEncryption = forEncryption;
		// a null key re-uses the key from the previous init
		if (keyParameter != null) {
			engine.Init(true, keyParameter);
		}
		nonceUsed = false;
		Reset();
	}

	/// <summary>
	/// The MAC size must be one the flag byte in G1 can encode - 64, 128, 256, 384 or 512 bits - and
	/// cannot exceed the block size.
	/// </summary>
	private bool IsValidMacSize(int macSizeInBits) {
		if (macSizeInBits > engine.GetBlockSize() * BITS_IN_BYTE) {
			return false;
		}
		switch (macSizeInBits) {
		case 64:
		case 128:
		case 256:
		case 384:
		case 512:
			return true;
		default:
			return false;
		}
	}

	public virtual string AlgorithmName {
		get {
			return engine.AlgorithmName + "/KCCM";
		}
	}

	public virtual IBlockCipher UnderlyingCipher {
		get {
			return engine;
		}
	}

	public virtual void ProcessAadByte(byte @in) {
		associatedText.Write((sbyte)@in);
	}

	public virtual void ProcessAadBytes(byte[] @in, int inOff, int len) {
		associatedText.Write(@in, inOff, len);
	}

	private void ProcessAssociatedText(int dataLen) {
		int aadLen = associatedText.Size();
		bool hasAssocText = aadLen > 0;
		// The G1 block binds the nonce, data length and MAC-size flag into the MAC and must be
		// processed unconditionally. DSTU 7624 carries the associated-data-present indicator as a flag
		// bit inside G1, so it is not a gate on computing G1: skipping G1 when no AAD is present leaves
		// the MAC independent of the nonce and enables cross-nonce forgery.
		JavaSystem.Arraycopy(nonce, 0, G1, 0, nonce.Length - Nb_ - 1);
		Pack.IntToLittleEndian(dataLen, buffer, 0);
		// for G1
		JavaSystem.Arraycopy(buffer, 0, G1, nonce.Length - Nb_ - 1, BYTES_IN_INT);
		G1[G1.Length - 1] = GetFlag(hasAssocText, macSize);
		engine.ProcessBlock(G1, 0, macBlock, 0);
		if (!hasAssocText) {
			return;
		}
		Pack.IntToLittleEndian(aadLen, buffer, 0);
		// for G2
		byte[] aad = associatedText.GetBuffer();
		if (aadLen <= engine.GetBlockSize() - Nb_) {
			for (int byteIndex = 0; byteIndex < aadLen; byteIndex++) {
				buffer[byteIndex + Nb_] ^= aad[byteIndex];
			}
			for (int byteIndex = 0; byteIndex < engine.GetBlockSize(); byteIndex++) {
				macBlock[byteIndex] ^= buffer[byteIndex];
			}
			engine.ProcessBlock(macBlock, 0, macBlock, 0);
			return;
		}
		for (int byteIndex = 0; byteIndex < engine.GetBlockSize(); byteIndex++) {
			macBlock[byteIndex] ^= buffer[byteIndex];
		}
		engine.ProcessBlock(macBlock, 0, macBlock, 0);
		int assocOff = 0;
		int authLen = aadLen;
		while (authLen > 0) {
			// authLen is the count of AAD bytes still to process (== aadLen - assocOff), so it is
			// exactly the remaining-in-block bound; only the final block is shorter than blockSize.
			for (int byteIndex = 0; byteIndex < engine.GetBlockSize() && byteIndex < authLen; byteIndex++) {
				macBlock[byteIndex] ^= aad[byteIndex + assocOff];
			}
			engine.ProcessBlock(macBlock, 0, macBlock, 0);
			assocOff += engine.GetBlockSize();
			authLen -= engine.GetBlockSize();
		}
	}

	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		data.Write((sbyte)@in);
		return 0;
	}

	public virtual int ProcessBytes(byte[] @in, int inOff, int inLen, byte[] @out, int outOff) {
		if (@in.Length < (inOff + inLen)) {
			throw new DataLengthException("input buffer too short");
		}
		data.Write(@in, inOff, inLen);
		return 0;
	}

	private void CheckNonceUnused() {
		if (forEncryption && nonceUsed) {
			throw new System.InvalidOperationException("KCCM cipher cannot be reused for encryption");
		}
	}

	public virtual int ProcessPacket(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		CheckNonceUnused();
		if (@in.Length - inOff < len) {
			throw new DataLengthException("input buffer too short");
		}
		if (!forEncryption && len < macSize) {
			throw new InvalidCipherTextException("data too short");
		}
		// the plaintext length goes into G1, taken from this call's input rather than the doFinal buffer
		// so that processPacket gives the same result whichever way it is reached.
		ProcessAssociatedText(forEncryption ? len : len - macSize);
		if (forEncryption) {
			if (@out.Length - outOff < len + macSize) {
				throw new OutputLengthException("output buffer too short");
			}
			nonceUsed = true;
			// Partial trailing block permitted: CalculateMac zero-pads it and the gamma
			// keystream is truncated below. See the interop caveat in the class javadoc (github #287).
			CalculateMac(@in, inOff, len);
			engine.ProcessBlock(nonce, 0, s, 0);
			int totalLength = len;
			while (totalLength > 0) {
				int blockLen = JavaMath.Min(totalLength, engine.GetBlockSize());
				ProcessBlock(@in, inOff, blockLen, @out, outOff);
				totalLength -= blockLen;
				inOff += blockLen;
				outOff += blockLen;
			}
			AdvanceGamma();
			engine.ProcessBlock(s, 0, buffer, 0);
			for (int byteIndex = 0; byteIndex < macSize; byteIndex++) {
				@out[outOff + byteIndex] = (byte)((sbyte)buffer[byteIndex] ^ (sbyte)macBlock[byteIndex]);
			}
			JavaSystem.Arraycopy(macBlock, 0, mac, 0, macSize);
			Reset();
			return len + macSize;
		}
		else {
			int dataLen = len - macSize;
			if (@out.Length - outOff < dataLen) {
				throw new OutputLengthException("output buffer too short");
			}
			engine.ProcessBlock(nonce, 0, s, 0);
			// Recover the plaintext into a private buffer and verify the MAC before writing any of it
			// to the caller's output: on a tag failure the caller's buffer must not be left holding
			// unverified gamma plaintext (matches CCMBlockCipher / GCMSIVBlockCipher). A partial
			// trailing block is permitted: the gamma keystream is truncated for the trailing block
			// and CalculateMac zero-pads it. See the interop caveat in the class javadoc (github #287).
			byte[] plain = new byte[dataLen];
			int plainOff = 0;
			int inPos = inOff;
			int totalLength = dataLen;
			while (totalLength > 0) {
				int blockLen = JavaMath.Min(totalLength, engine.GetBlockSize());
				ProcessBlock(@in, inPos, blockLen, plain, plainOff);
				totalLength -= blockLen;
				inPos += blockLen;
				plainOff += blockLen;
			}
			// recover the appended (masked) MAC using the next keystream block
			AdvanceGamma();
			engine.ProcessBlock(s, 0, buffer, 0);
			byte[] recoveredMac = new byte[macSize];
			for (int byteIndex = 0; byteIndex < macSize; byteIndex++) {
				recoveredMac[byteIndex] = (byte)((sbyte)buffer[byteIndex] ^ (sbyte)@in[inPos + byteIndex]);
			}
			// recompute the MAC over the recovered plaintext and compare
			CalculateMac(plain, 0, dataLen);
			JavaSystem.Arraycopy(macBlock, 0, mac, 0, macSize);
			if (!Arrays.ConstantTimeAreEqual(mac, recoveredMac)) {
				Arrays.Clear(plain);
				Arrays.Clear(macBlock);
				Arrays.Clear(mac);
				throw new InvalidCipherTextException("mac check failed");
			}
			// Only now (MAC verified) expose the recovered plaintext in the caller's output. The MAC
			// is not written to the output - it is consumed for verification and is available via
			// getMac() - matching the standard AEAD contract (CCMBlockCipher / GCMBlockCipher / KGCM).
			JavaSystem.Arraycopy(plain, 0, @out, outOff, dataLen);
			Reset();
			return dataLen;
		}
	}

	private void ProcessBlock(byte[] input, int inOff, int blockLen, byte[] output, int outOff) {
		AdvanceGamma();
		engine.ProcessBlock(s, 0, buffer, 0);
		// blockLen == engine.getBlockSize() for a full block; a shorter value truncates the
		// gamma keystream for a trailing partial block.
		for (int byteIndex = 0; byteIndex < blockLen; byteIndex++) {
			output[outOff + byteIndex] = (byte)((sbyte)buffer[byteIndex] ^ (sbyte)input[inOff + byteIndex]);
		}
	}

	/// <summary>
	/// Advance the gamma counter by adding <c>counter</c> to <c>s</c> as a little-endian
	/// multi-byte integer with carry propagation (counter[0] is the least significant byte).
	/// The carry must propagate across the whole block: without it only s[0] ever changes, so
	/// the keystream block E(s) repeats every 256 blocks and any message longer than 255 blocks
	/// is encrypted with a repeating keystream (a two-time pad). See github #287.
	/// </summary>
	private void AdvanceGamma() {
		int carry = 0;
		for (int byteIndex = 0; byteIndex < counter.Length; byteIndex++) {
			carry += (s[byteIndex] & 0xFF) + (counter[byteIndex] & 0xFF);
			s[byteIndex] = (byte)carry;
			carry >>>= 8;
		}
	}

	private void CalculateMac(byte[] authText, int authOff, int len) {
		int totalLen = len;
		while (totalLen > 0) {
			// A trailing partial block is XORed in over its actual length only; the remaining
			// bytes of macBlock are left unchanged, i.e. the block is zero-padded.
			int blockLen = JavaMath.Min(totalLen, engine.GetBlockSize());
			for (int byteIndex = 0; byteIndex < blockLen; byteIndex++) {
				macBlock[byteIndex] ^= authText[authOff + byteIndex];
			}
			engine.ProcessBlock(macBlock, 0, macBlock, 0);
			totalLen -= blockLen;
			authOff += blockLen;
		}
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		int len = ProcessPacket(data.GetBuffer(), 0, data.Size(), @out, outOff);
		Reset();
		return len;
	}

	public virtual byte[] Mac {
		get {
			return Arrays.Clone(mac);
		}
	}

	public virtual int GetUpdateOutputSize(int len) {
		// KCCM (like CCM/KGCM) buffers all input via processBytes and only produces output at
		// doFinal, so an update call yields nothing; returning len made the JCA layer under-size
		// the decrypt output buffer and throw ShortBufferException (github #2354).
		return 0;
	}

	public virtual int GetOutputSize(int len) {
		int totalData = len + data.Size();
		if (forEncryption) {
			return totalData + macSize;
		}
		return totalData < macSize ? 0 : totalData - macSize;
	}

	public virtual void Reset() {
		Arrays.Fill(G1, unchecked((byte)(0)));
		Arrays.Fill(buffer, unchecked((byte)(0)));
		Arrays.Fill(counter, unchecked((byte)(0)));
		Arrays.Fill(macBlock, unchecked((byte)(0)));
		counter[0] = 0x01;
		// defined in standard
		data.Reset();
		associatedText.Reset();
		if (initialAssociatedText != null) {
			ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
		}
	}

	private byte GetFlag(bool authTextPresents, int macSize) {
		StringBuilder flagByte = new StringBuilder();
		if (authTextPresents) {
			flagByte.Append("1");
		}
		else {
			flagByte.Append("0");
		}
		switch (macSize) {
		case 8:
			flagByte.Append("010");
			// binary 2
			break;
		case 16:
			flagByte.Append("011");
			// binary 3
			break;
		case 32:
			flagByte.Append("100");
			// binary 4
			break;
		case 48:
			flagByte.Append("101");
			// binary 5
			break;
		case 64:
			flagByte.Append("110");
			// binary 6
			break;
		}
		string binaryNb = Integer.ToBinaryString(Nb_ - 1);
		while (binaryNb.Length < 4) {
			binaryNb = (new StringBuilder(binaryNb)).Insert(0, "0").ToString();
		}
		flagByte.Append(binaryNb);
		return (byte)Integer.ParseInt(flagByte.ToString(), 2);
	}

	internal partial class ExposedByteArrayOutputStream : ByteArrayOutputStream {
		internal ExposedByteArrayOutputStream() {
		}

		internal virtual byte[] GetBuffer() {
			return this.buf;
		}
	}
}
