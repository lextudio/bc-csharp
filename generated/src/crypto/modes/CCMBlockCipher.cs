namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CbcBlockCipherMac = Org.BouncyCastle.Crypto.Macs.CbcBlockCipherMac;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// Implements the Counter with Cipher Block Chaining mode (CCM) detailed in
/// NIST Special Publication 800-38C.
/// </summary>
/// <remarks>Note: this mode is a packet mode - it needs all the data up front.</remarks>
public partial class CcmBlockCipher : ICcmModeCipher {
	private IBlockCipher cipher;

	private int blockSize;

	private bool forEncryption;

	private byte[] nonce;

	private byte[] initialAssociatedText;

	private int macSize;

	private ICipherParameters keyParam;

	private byte[] lastKey;

	// set once an encryption has used the current key and nonce, cleared only by init
	private bool nonceUsed;

	private byte[] macBlock;

	private CcmBlockCipher.ExposedByteArrayOutputStream associatedText = new CcmBlockCipher.ExposedByteArrayOutputStream();

	private CcmBlockCipher.ExposedByteArrayOutputStream data = new CcmBlockCipher.ExposedByteArrayOutputStream();

	/// <summary>Return a new CCM mode cipher based on the passed in base cipher</summary>
	/// <param name="cipher">the base cipher for the CCM mode.</param>
	public static ICcmModeCipher NewInstance(IBlockCipher cipher) {
		return new CcmBlockCipher(cipher);
	}

	/// <summary>Basic constructor.</summary>
	/// <param name="c">the block cipher to be used.</param>
	/// <remarks>Deprecated. use the CCMBlockCipher.newInstance() static method.</remarks>
	public CcmBlockCipher(IBlockCipher c) {
		this.cipher = c;
		this.blockSize = c.GetBlockSize();
		this.macBlock = new byte[blockSize];
		if (blockSize != 16) {
			throw new System.ArgumentException("cipher required with a block size of 16.");
		}
	}

	/// <summary>return the underlying block cipher that we are wrapping.</summary>
	/// <returns>the underlying block cipher that we are wrapping.</returns>
	public virtual IBlockCipher UnderlyingCipher {
		get {
			return cipher;
		}
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		ICipherParameters cipherParameters;
		byte[] newNonce;
		if (@params is AeadParameters) {
			AeadParameters param = (AeadParameters)@params;
			newNonce = param.Nonce;
			initialAssociatedText = param.AssociatedText;
			macSize = GetMacSize(param.MacSize);
			cipherParameters = param.Key;
		}
		else if (@params is ParametersWithIV) {
			ParametersWithIV param = (ParametersWithIV)@params;
			newNonce = param.IV;
			initialAssociatedText = null;
			macSize = GetMacSize(64);
			cipherParameters = param.Parameters;
		}
		else {
			throw new System.ArgumentException("invalid parameters passed to CCM: " + @params.GetType().GetName());
		}
		// RFC 5116 sec. 2.1 requires every nonce passed to an AEAD encryption operation to be
		// distinct for a given key; sec. 5.3.1 notes CCM nonce reuse "undermines the security for
		// the messages processed" (here CTR keystream reuse plus a forgeable CBC-MAC; see also NIST
		// SP 800-38C / RFC 3610). That obligation is the caller's, so this guard enforces it
		// defensively, mirroring GCMBlockCipher. A null key parameter (explicit key re-use) with a
		// repeated nonce is also caught. A fresh nonce or key, or init for decryption, are unaffected;
		// reuse without a new init is refused separately (nonceUsed).
		if (forEncryption && nonce != null && Arrays.AreEqual(nonce, newNonce)) {
			if (cipherParameters == null) {
				throw new System.ArgumentException("cannot reuse nonce for CCM encryption");
			}
			if (cipherParameters is KeyParameter && Arrays.AreEqual(lastKey, ((KeyParameter)cipherParameters).Key)) {
				throw new System.ArgumentException("cannot reuse nonce for CCM encryption");
			}
		}
		nonce = newNonce;
		// NOTE: Very basic support for key re-use, but no performance gain from it
		if (cipherParameters != null) {
			keyParam = cipherParameters;
			if (cipherParameters is KeyParameter) {
				lastKey = ((KeyParameter)cipherParameters).Key;
			}
		}
		if (nonce == null || nonce.Length < 7 || nonce.Length > 13) {
			throw new System.ArgumentException("nonce must have length from 7 to 13 octets");
		}
		nonceUsed = false;
		Reset();
	}

	public virtual string AlgorithmName {
		get {
			return cipher.AlgorithmName + "/CCM";
		}
	}

	public virtual void ProcessAadByte(byte @in) {
		associatedText.Write((sbyte)@in);
	}

	public virtual void ProcessAadBytes(byte[] @in, int inOff, int len) {
		// TODO: Process AAD online
		associatedText.Write(@in, inOff, len);
	}

	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		data.Write((sbyte)@in);
		return 0;
	}

	public virtual int ProcessBytes(byte[] @in, int inOff, int inLen, byte[] @out, int outOff) {
		if (@in.Length < (inOff + inLen)) {
			throw new DataLengthException("Input buffer too short");
		}
		data.Write(@in, inOff, inLen);
		return 0;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		int len = ProcessPacket(data.GetBuffer(), 0, data.Size(), @out, outOff);
		Reset();
		return len;
	}

	public virtual void Reset() {
		cipher.Reset();
		// the buffered message is plaintext when encrypting, so clear it rather than only rewinding the stream
		Arrays.Fill(associatedText.GetBuffer(), 0, associatedText.Size(), unchecked((byte)(0)));
		associatedText.Reset();
		Arrays.Fill(data.GetBuffer(), 0, data.Size(), unchecked((byte)(0)));
		data.Reset();
	}

	/// <summary>
	/// Returns a byte array containing the mac calculated as part of the
	/// last encrypt or decrypt operation.
	/// </summary>
	/// <value>the last mac calculated.</value>
	public virtual byte[] Mac {
		get {
			byte[] mac = new byte[macSize];
			JavaSystem.Arraycopy(macBlock, 0, mac, 0, mac.Length);
			return mac;
		}
	}

	public virtual int GetUpdateOutputSize(int len) {
		return 0;
	}

	public virtual int GetOutputSize(int len) {
		int totalData = len + data.Size();
		if (forEncryption) {
			return totalData + macSize;
		}
		return totalData < macSize ? 0 : totalData - macSize;
	}

	private void CheckNonceUnused() {
		if (forEncryption && nonceUsed) {
			throw new System.InvalidOperationException("CCM cipher cannot be reused for encryption");
		}
	}

	/// <summary>Process a packet of data for either CCM decryption or encryption.</summary>
	/// <param name="in">data for processing.</param>
	/// <param name="inOff">offset at which data starts in the input array.</param>
	/// <param name="inLen">length of the data in the input array.</param>
	/// <returns>a byte array containing the processed input..</returns>
	/// <exception cref="InvalidCipherTextException">if the input data is truncated or the mac check fails.</exception>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher is not appropriately set up.</remarks>
	public virtual byte[] ProcessPacket(byte[] @in, int inOff, int inLen) {
		byte[] output;
		if (forEncryption) {
			output = new byte[inLen + macSize];
		}
		else {
			if (inLen < macSize) {
				throw new InvalidCipherTextException("data too short");
			}
			output = new byte[inLen - macSize];
		}
		ProcessPacket(@in, inOff, inLen, output, 0);
		return output;
	}

	/// <summary>Process a packet of data for either CCM decryption or encryption.</summary>
	/// <param name="in">data for processing.</param>
	/// <param name="inOff">offset at which data starts in the input array.</param>
	/// <param name="inLen">length of the data in the input array.</param>
	/// <param name="output">output array.</param>
	/// <param name="outOff">offset into output array to start putting processed bytes.</param>
	/// <returns>the number of bytes added to output.</returns>
	/// <exception cref="InvalidCipherTextException">if the input data is truncated or the mac check fails.</exception>
	/// <exception cref="DataLengthException">if output buffer too short.</exception>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher is not appropriately set up.</remarks>
	public virtual int ProcessPacket(byte[] @in, int inOff, int inLen, byte[] output, int outOff) {
		// TODO: handle null keyParam (e.g. via RepeatedKeySpec)
		// Need to keep the CTR and CBC Mac parts around and reset
		if (keyParam == null) {
			throw new System.InvalidOperationException("CCM cipher unitialized.");
		}
		CheckNonceUnused();
		int n = nonce.Length;
		int q = 15 - n;
		if (q < 4) {
			int limitLen = 1 << (8 * q);
			// no input length adjustment for encryption
			int inputAdjustment = 0;
			if (!forEncryption) {
				// input includes the tag: the limit applies to the payload only.
				inputAdjustment = macSize;
			}
			if ((inLen - inputAdjustment) >= limitLen) {
				throw new System.InvalidOperationException("CCM packet too large for choice of q");
			}
		}
		byte[] iv = new byte[blockSize];
		iv[0] = (byte)((q - 1) & 0x7);
		JavaSystem.Arraycopy(nonce, 0, iv, 1, nonce.Length);
		IBlockCipher ctrCipher = SicBlockCipher.NewInstance(cipher);
		ctrCipher.Init(forEncryption, new ParametersWithIV(keyParam, iv));
		int outputLen;
		int inIndex = inOff;
		int outIndex = outOff;
		if (forEncryption) {
			outputLen = inLen + macSize;
			if (output.Length < (outputLen + outOff)) {
				throw new OutputLengthException("Output buffer too short.");
			}
			nonceUsed = true;
			CalculateMac(@in, inOff, inLen, macBlock);
			byte[] encMac = new byte[blockSize];
			ctrCipher.ProcessBlock(macBlock, 0, encMac, 0);
			// S0
			while (inIndex < (inOff + inLen - blockSize)) {
				ctrCipher.ProcessBlock(@in, inIndex, output, outIndex);
				outIndex += blockSize;
				inIndex += blockSize;
			}
			byte[] block = new byte[blockSize];
			JavaSystem.Arraycopy(@in, inIndex, block, 0, inLen + inOff - inIndex);
			ctrCipher.ProcessBlock(block, 0, block, 0);
			JavaSystem.Arraycopy(block, 0, output, outIndex, inLen + inOff - inIndex);
			JavaSystem.Arraycopy(encMac, 0, output, outOff + inLen, macSize);
		}
		else {
			if (inLen < macSize) {
				throw new InvalidCipherTextException("data too short");
			}
			outputLen = inLen - macSize;
			if (output.Length < (outputLen + outOff)) {
				throw new OutputLengthException("Output buffer too short.");
			}
			JavaSystem.Arraycopy(@in, inOff + outputLen, macBlock, 0, macSize);
			ctrCipher.ProcessBlock(macBlock, 0, macBlock, 0);
			for (int i = macSize; i != macBlock.Length; i++) {
				macBlock[i] = 0;
			}
			// Decrypt into a private buffer and verify the MAC before writing any plaintext to the
			// caller's output: on a tag-check failure the caller's buffer must not be left holding
			// unverified CTR plaintext (NIST SP 800-38C 6.2 returns FAIL without revealing P; this
			// matches GCMSIVBlockCipher). CCM is non-streaming, so the whole payload is buffered here
			// regardless.
			byte[] plain = new byte[outputLen];
			int plainIndex = 0;
			while (inIndex < (inOff + outputLen - blockSize)) {
				ctrCipher.ProcessBlock(@in, inIndex, plain, plainIndex);
				plainIndex += blockSize;
				inIndex += blockSize;
			}
			byte[] block = new byte[blockSize];
			JavaSystem.Arraycopy(@in, inIndex, block, 0, outputLen - (inIndex - inOff));
			ctrCipher.ProcessBlock(block, 0, block, 0);
			JavaSystem.Arraycopy(block, 0, plain, plainIndex, outputLen - (inIndex - inOff));
			byte[] calculatedMacBlock = new byte[blockSize];
			CalculateMac(plain, 0, outputLen, calculatedMacBlock);
			if (!Arrays.ConstantTimeAreEqual(macBlock, calculatedMacBlock)) {
				Arrays.Clear(plain);
				Arrays.Clear(block);
				Arrays.Clear(macBlock);
				throw new InvalidCipherTextException("mac check in CCM failed");
			}
			JavaSystem.Arraycopy(plain, 0, output, outOff, outputLen);
			Arrays.Clear(plain);
			Arrays.Clear(block);
		}
		return outputLen;
	}

	private int CalculateMac(byte[] data, int dataOff, int dataLen, byte[] macBlock) {
		IMac cMac = new CbcBlockCipherMac(cipher, macSize * 8);
		cMac.Init(keyParam);
		//
		// build b0
		//
		byte[] b0 = new byte[16];
		if (HasAssociatedText()) {
			b0[0] = unchecked((byte)(b0[0] | (0x40)));
		}
		b0[0] = unchecked((byte)(b0[0] | ((((cMac.GetMacSize() - 2) / 2) & 0x7) << 3)));
		b0[0] = unchecked((byte)(b0[0] | (((15 - nonce.Length) - 1) & 0x7)));
		JavaSystem.Arraycopy(nonce, 0, b0, 1, nonce.Length);
		// the length field is exactly q octets, it must never run into the nonce
		int q = 15 - nonce.Length;
		int len = dataLen;
		for (int count = 1; count <= q; count++) {
			b0[b0.Length - count] = (byte)(len & 0xff);
			len >>>= 8;
		}
		if (len != 0) {
			throw new System.InvalidOperationException("CCM packet too large for choice of q");
		}
		cMac.BlockUpdate(b0, 0, b0.Length);
		//
		// process associated text
		//
		if (HasAssociatedText()) {
			int extra;
			int textLength = GetAssociatedTextLength();
			if (textLength < ((1 << 16) - (1 << 8))) {
				cMac.Update((byte)(textLength >> 8));
				cMac.Update((byte)textLength);
				extra = 2;
			}
			else {
				cMac.Update(unchecked((byte)(0xff)));
				cMac.Update(unchecked((byte)(0xfe)));
				cMac.Update((byte)(textLength >> 24));
				cMac.Update((byte)(textLength >> 16));
				cMac.Update((byte)(textLength >> 8));
				cMac.Update((byte)textLength);
				extra = 6;
			}
			if (initialAssociatedText != null) {
				cMac.BlockUpdate(initialAssociatedText, 0, initialAssociatedText.Length);
			}
			if (associatedText.Size() > 0) {
				cMac.BlockUpdate(associatedText.GetBuffer(), 0, associatedText.Size());
			}
			extra = (extra + textLength) % 16;
			if (extra != 0) {
				for (int i = extra; i != 16; i++) {
					cMac.Update(unchecked((byte)(0x00)));
				}
			}
		}
		//
		// add the text
		//
		cMac.BlockUpdate(data, dataOff, dataLen);
		return cMac.DoFinal(macBlock, 0);
	}

	private static int GetMacSize(int requestedMacBits) {
		if (requestedMacBits < 32 || requestedMacBits > 128 || 0 != (requestedMacBits & 15)) {
			throw new System.ArgumentException("tag length in octets must be one of {4,6,8,10,12,14,16}");
		}
		return requestedMacBits >>> 3;
	}

	private int GetAssociatedTextLength() {
		return associatedText.Size() + ((initialAssociatedText == null) ? 0 : initialAssociatedText.Length);
	}

	private bool HasAssociatedText() {
		return GetAssociatedTextLength() > 0;
	}

	internal partial class ExposedByteArrayOutputStream : ByteArrayOutputStream {
		internal ExposedByteArrayOutputStream() {
		}

		internal virtual byte[] GetBuffer() {
			return this.buf;
		}
	}
}
