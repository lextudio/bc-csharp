namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IGcmMultiplier = Org.BouncyCastle.Crypto.Modes.Gcm.IGcmMultiplier;
using Integers = Org.BouncyCastle.Utilities.Integers;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Longs = Org.BouncyCastle.Utilities.Longs;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using Tables4kGcmMultiplier = Org.BouncyCastle.Crypto.Modes.Gcm.Tables4kGcmMultiplier;

/// <summary>GCM-SIV Mode.</summary>
/// <remarks>
/// <para>It should be noted that the specified limit of 236 bytes is not supported. This is because all bytes are
/// cached in a ByteArrayOutputStream object (which has a limit of a little less than 231 bytes),
/// and are output on the doFinal() call (which can only process a maximum of 231 bytes).</para>
/// <para>The practical limit of 231 - 24 bytes is policed, and attempts to breach the limit will be rejected</para>
/// <para>In order to properly support the higher limit, an extended form of ByteArrayOutputStream would be needed
/// which would use multiple arrays to store the data. In addition, a new doOutput method would be required (similar
/// to that in XOF digests), which would allow the data to be output over multiple calls. Alternatively an extended
/// form of ByteArrayInputStream could be used to deliver the data.</para>
/// </remarks>
public partial class GcmSivBlockCipher : IAeadBlockCipher {
	/// <summary>The buffer length.</summary>
	private const int BUFLEN = 16;

	/// <summary>The halfBuffer length.</summary>
	private const int HALFBUFLEN = BUFLEN >> 1;

	/// <summary>The nonce length.</summary>
	private const int NONCELEN = 12;

	/// <summary>
	/// The maximum data length (AEAD/PlainText). Due to implementation constraints this is restricted to the maximum
	/// array length (https://programming.guide/java/array-maximum-length.html) minus the BUFLEN to allow for the MAC
	/// </summary>
	private const int MAX_DATALEN = Integer.MAX_VALUE - 8 - BUFLEN;

	/// <summary>The top bit mask.</summary>
	private const byte MASK = unchecked((byte)(0x80));

	/// <summary>The addition constant.</summary>
	private const byte ADD = unchecked((byte)(0xE1));

	/// <summary>The initialisation flag.</summary>
	private const int INIT = 1;

	/// <summary>The aeadComplete flag.</summary>
	private const int AEAD_COMPLETE = 2;

	/// <summary>The cipher.</summary>
	private readonly IBlockCipher theCipher;

	/// <summary>The multiplier.</summary>
	private readonly IGcmMultiplier theMultiplier;

	/// <summary>The gHash buffer.</summary>
	private readonly byte[] theGHash = new byte[BUFLEN];

	/// <summary>The reverse buffer.</summary>
	private readonly byte[] theReverse = new byte[BUFLEN];

	/// <summary>The aeadHasher.</summary>
	private readonly GcmSivBlockCipher.GcmSivHasher theAEADHasher;

	/// <summary>The dataHasher.</summary>
	private readonly GcmSivBlockCipher.GcmSivHasher theDataHasher;

	/// <summary>The plainDataStream.</summary>
	private GcmSivBlockCipher.GcmSivCache thePlain;

	/// <summary>The encryptedDataStream (decryption only).</summary>
	private GcmSivBlockCipher.GcmSivCache theEncData;

	/// <summary>Are we encrypting?</summary>
	private bool forEncryption;

	/// <summary>The initialAEAD.</summary>
	private byte[] theInitialAEAD;

	/// <summary>The nonce.</summary>
	private byte[] theNonce;

	/// <summary>The flags.</summary>
	private int theFlags;

	// defined fixed
	private byte[] macBlock = new byte[16];

	/// <summary>Constructor.</summary>
	public GcmSivBlockCipher() : this(AesEngine.NewInstance()) {
	}

	/// <summary>Constructor.</summary>
	/// <param name="pCipher">the underlying cipher</param>
	public GcmSivBlockCipher(IBlockCipher pCipher) : this(pCipher, new Tables4kGcmMultiplier()) {
	}

	/// <summary>Constructor.</summary>
	/// <param name="pCipher">the underlying cipher</param>
	/// <param name="pMultiplier">the multiplier</param>
	public GcmSivBlockCipher(IBlockCipher pCipher, IGcmMultiplier pMultiplier) {
		/* Ensure that the cipher is the correct size */
		if (pCipher.GetBlockSize() != BUFLEN) {
			throw new System.ArgumentException("Cipher required with a block size of " + BUFLEN + ".");
		}
		/* Store parameters */
		theCipher = pCipher;
		theMultiplier = pMultiplier;
		/* Create the hashers */
		theAEADHasher = new GcmSivBlockCipher.GcmSivHasher(this);
		theDataHasher = new GcmSivBlockCipher.GcmSivHasher(this);
	}

	public virtual IBlockCipher UnderlyingCipher {
		get {
			return theCipher;
		}
	}

	public virtual void Init(bool pEncrypt, ICipherParameters cipherParameters) {
		/* Set defaults */
		byte[] myInitialAEAD = null;
		byte[] myNonce = null;
		KeyParameter myKey = null;
		/* Access parameters */
		if (cipherParameters is AeadParameters) {
			AeadParameters myAEAD = (AeadParameters)cipherParameters;
			myInitialAEAD = myAEAD.AssociatedText;
			myNonce = myAEAD.Nonce;
			myKey = myAEAD.Key;
		}
		else if (cipherParameters is ParametersWithIV) {
			ParametersWithIV myParms = (ParametersWithIV)cipherParameters;
			myNonce = myParms.IV;
			myKey = (KeyParameter)myParms.Parameters;
		}
		else {
			throw new System.ArgumentException("invalid parameters passed to GCM-SIV");
		}
		/* Check nonceSize */
		if (myNonce == null || myNonce.Length != NONCELEN) {
			throw new System.ArgumentException("Invalid nonce");
		}
		/* Check keysize */
		if (myKey == null || (myKey.KeyLength != BUFLEN && myKey.KeyLength != (BUFLEN << 1))) {
			throw new System.ArgumentException("Invalid key");
		}
		/* Reset details */
		forEncryption = pEncrypt;
		theInitialAEAD = myInitialAEAD;
		theNonce = myNonce;
		/* Initialise the keys */
		DeriveKeys(myKey);
		ResetStreams();
	}

	public virtual string AlgorithmName {
		get {
			return theCipher.AlgorithmName + "-GCM-SIV";
		}
	}

	/// <summary>check AEAD status.</summary>
	/// <param name="pLen">the aeadLength</param>
	private void CheckAEADStatus(int pLen) {
		/* Check we are initialised */
		if ((theFlags & INIT) == 0) {
			throw new System.InvalidOperationException("Cipher is not initialised");
		}
		/* Check AAD is allowed */
		if ((theFlags & AEAD_COMPLETE) != 0) {
			throw new System.InvalidOperationException("AEAD data cannot be processed after ordinary data");
		}
		/* Make sure that we haven't breached AEAD data limit */
		if (Longs.CompareUnsigned(unchecked((long)(theAEADHasher.getBytesProcessed())), MAX_DATALEN - pLen) > 0) {
			throw new System.InvalidOperationException("AEAD byte count exceeded");
		}
	}

	/// <summary>check status.</summary>
	/// <param name="pLen">the dataLength</param>
	private void CheckStatus(int pLen) {
		/* Check we are initialised */
		if ((theFlags & INIT) == 0) {
			throw new System.InvalidOperationException("Cipher is not initialised");
		}
		/* Complete the AEAD section if this is the first data */
		if ((theFlags & AEAD_COMPLETE) == 0) {
			theAEADHasher.completeHash();
			theFlags |= AEAD_COMPLETE;
		}
		/* Make sure that we haven't breached data limit */
		long dataLimit = MAX_DATALEN;
		long currBytes = thePlain.Size();
		if (!forEncryption) {
			dataLimit += BUFLEN;
			currBytes = theEncData.Size();
		}
		if (Longs.CompareUnsigned(currBytes, dataLimit - pLen) > 0) {
			throw new System.InvalidOperationException("byte count exceeded");
		}
	}

	public virtual void ProcessAadByte(byte pByte) {
		/* Check that we can supply AEAD */
		CheckAEADStatus(1);
		/* Process the aead */
		theAEADHasher.UpdateHash(pByte);
	}

	public virtual void ProcessAadBytes(byte[] pData, int pOffset, int pLen) {
		/* Check that we can supply AEAD */
		CheckAEADStatus(pLen);
		/* Check input buffer */
		CheckBuffer(pData, pOffset, pLen, false);
		/* Process the aead */
		theAEADHasher.UpdateHash(pData, pOffset, pLen);
	}

	public virtual int ProcessByte(byte pByte, byte[] pOutput, int pOutOffset) {
		/* Check that we have initialised */
		CheckStatus(1);
		/* Store the data */
		if (forEncryption) {
			thePlain.Write((sbyte)pByte);
			theDataHasher.UpdateHash(pByte);
		}
		else {
			theEncData.Write((sbyte)pByte);
		}
		/* No data returned */
		return 0;
	}

	public virtual int ProcessBytes(byte[] pData, int pOffset, int pLen, byte[] pOutput, int pOutOffset) {
		/* Check that we have initialised */
		CheckStatus(pLen);
		/* Check input buffer */
		CheckBuffer(pData, pOffset, pLen, false);
		/* Store the data */
		if (forEncryption) {
			thePlain.Write(pData, pOffset, pLen);
			theDataHasher.UpdateHash(pData, pOffset, pLen);
		}
		else {
			theEncData.Write(pData, pOffset, pLen);
		}
		/* No data returned */
		return 0;
	}

	public virtual int DoFinal(byte[] pOutput, int pOffset) {
		/* Check that we have initialised */
		CheckStatus(0);
		/* Check output buffer */
		CheckBuffer(pOutput, pOffset, GetOutputSize(0), true);
		/* If we are encrypting */
		if (forEncryption) {
			/* Derive the tag */
			byte[] myTag = CalculateTag();
			/* encrypt the plain text */
			int myDataLen = BUFLEN + EncryptPlain(myTag, pOutput, pOffset);
			/* Add the tag to the output */
			JavaSystem.Arraycopy(myTag, 0, pOutput, pOffset + thePlain.Size(), BUFLEN);
			JavaSystem.Arraycopy(myTag, 0, macBlock, 0, macBlock.Length);
			/* Reset the streams */
			ResetStreams();
			return myDataLen;
			/* else we are decrypting */
		}
		else {
			/* decrypt to plain text */
			DecryptPlain();
			/* Release plain text */
			int myDataLen = thePlain.Size();
			byte[] mySrc = thePlain.GetBuffer();
			JavaSystem.Arraycopy(mySrc, 0, pOutput, pOffset, myDataLen);
			/* Reset the streams */
			ResetStreams();
			return myDataLen;
		}
	}

	public virtual byte[] Mac {
		get {
			return Arrays.Clone(macBlock);
		}
	}

	public virtual int GetUpdateOutputSize(int pLen) {
		return 0;
	}

	public virtual int GetOutputSize(int pLen) {
		if (forEncryption) {
			return pLen + thePlain.Size() + BUFLEN;
		}
		int myCurr = pLen + theEncData.Size();
		return myCurr > BUFLEN ? myCurr - BUFLEN : 0;
	}

	public virtual void Reset() {
		ResetStreams();
	}

	/// <summary>Reset Streams.</summary>
	private void ResetStreams() {
		/* Clear the plainText buffer */
		if (thePlain != null) {
			thePlain.ClearBuffer();
		}
		/* Reset hashers */
		theAEADHasher.Reset();
		theDataHasher.Reset();
		/* Recreate streams (to release memory) */
		thePlain = new GcmSivBlockCipher.GcmSivCache();
		theEncData = forEncryption ? null : new GcmSivBlockCipher.GcmSivCache();
		/* Initialise AEAD if required */
		theFlags &= ~AEAD_COMPLETE;
		Arrays.Fill(theGHash, unchecked((byte)(0)));
		if (theInitialAEAD != null) {
			theAEADHasher.UpdateHash(theInitialAEAD, 0, theInitialAEAD.Length);
		}
	}

	/// <summary>Obtain buffer length (allowing for null).</summary>
	/// <param name="pBuffer">the buffere</param>
	/// <returns>the length</returns>
	private static int BufLength(byte[] pBuffer) {
		return pBuffer == null ? 0 : pBuffer.Length;
	}

	/// <summary>Check buffer.</summary>
	/// <param name="pBuffer">the buffer</param>
	/// <param name="pOffset">the offset</param>
	/// <param name="pLen">the length</param>
	/// <param name="pOutput">is this an output buffer?</param>
	private static void CheckBuffer(byte[] pBuffer, int pOffset, int pLen, bool pOutput) {
		/* Access lengths */
		int myBufLen = BufLength(pBuffer);
		int myLast = pOffset + pLen;
		/* Check for negative values and buffer overflow */
		bool badLen = pLen < 0 || pOffset < 0 || myLast < 0;
		if (badLen || myLast > myBufLen) {
			throw pOutput ? (DataLengthException)(new OutputLengthException("Output buffer too short.")) : new DataLengthException("Input buffer too short.");
		}
	}

	/// <summary>encrypt data stream.</summary>
	/// <param name="pCounter">the counter</param>
	/// <param name="pTarget">the target buffer</param>
	/// <param name="pOffset">the target offset</param>
	/// <returns>the length of data encrypted</returns>
	private int EncryptPlain(byte[] pCounter, byte[] pTarget, int pOffset) {
		/* Access buffer and length */
		byte[] mySrc = thePlain.GetBuffer();
		byte[] myCounter = Arrays.Clone(pCounter);
		myCounter[BUFLEN - 1] |= MASK;
		byte[] myMask = new byte[BUFLEN];
		int myRemaining = thePlain.Size();
		int myOff = 0;
		/* While we have data to process */
		while (myRemaining > 0) {
			/* Generate the next mask */
			theCipher.ProcessBlock(myCounter, 0, myMask, 0);
			/* Xor data into mask */
			int myLen = JavaMath.Min(BUFLEN, myRemaining);
			XorBlock(myMask, mySrc, myOff, myLen);
			/* Copy encrypted data to output */
			JavaSystem.Arraycopy(myMask, 0, pTarget, pOffset + myOff, myLen);
			/* Adjust counters */
			myRemaining -= myLen;
			myOff += myLen;
			IncrementCounter(myCounter);
		}
		/* Return the amount of data processed */
		return thePlain.Size();
	}

	/// <summary>decrypt data stream.</summary>
	/// <exception cref="InvalidCipherTextException">on data too short or mac check failed</exception>
	private void DecryptPlain() {
		/* Access buffer and length */
		byte[] mySrc = theEncData.GetBuffer();
		int myRemaining = theEncData.Size() - BUFLEN;
		/* Check for insufficient data */
		if (myRemaining < 0) {
			throw new InvalidCipherTextException("Data too short");
		}
		/* Access counter */
		byte[] myExpected = Arrays.CopyOfRange(mySrc, myRemaining, myRemaining + BUFLEN);
		byte[] myCounter = Arrays.Clone(myExpected);
		myCounter[BUFLEN - 1] |= MASK;
		byte[] myMask = new byte[BUFLEN];
		int myOff = 0;
		/* While we have data to process */
		while (myRemaining > 0) {
			/* Generate the next mask */
			theCipher.ProcessBlock(myCounter, 0, myMask, 0);
			/* Xor data into mask */
			int myLen = JavaMath.Min(BUFLEN, myRemaining);
			XorBlock(myMask, mySrc, myOff, myLen);
			/* Write data to plain dataStream */
			thePlain.Write(myMask, 0, myLen);
			theDataHasher.UpdateHash(myMask, 0, myLen);
			/* Adjust counters */
			myRemaining -= myLen;
			myOff += myLen;
			IncrementCounter(myCounter);
		}
		/* Derive and check the tag */
		byte[] myTag = CalculateTag();
		if (!Arrays.ConstantTimeAreEqual(myTag, myExpected)) {
			Reset();
			throw new InvalidCipherTextException("mac check failed");
		}
		JavaSystem.Arraycopy(myTag, 0, macBlock, 0, macBlock.Length);
	}

	/// <summary>calculate tag.</summary>
	/// <returns>the calculated tag</returns>
	private byte[] CalculateTag() {
		/* Complete the hash */
		theDataHasher.completeHash();
		byte[] myPolyVal = CompletePolyVal();
		/* calculate polyVal */
		byte[] myResult = new byte[BUFLEN];
		/* Fold in the nonce */
		for (int i = 0; i < NONCELEN; i++) {
			myPolyVal[i] ^= theNonce[i];
		}
		/* Clear top bit */
		myPolyVal[BUFLEN - 1] = unchecked((byte)(myPolyVal[BUFLEN - 1] & ((unchecked((sbyte)MASK) - 1))));
		/* Calculate tag and return it */
		theCipher.ProcessBlock(myPolyVal, 0, myResult, 0);
		return myResult;
	}

	/// <summary>complete polyVAL.</summary>
	/// <returns>the calculated value</returns>
	private byte[] CompletePolyVal() {
		/* Build the polyVal result */
		byte[] myResult = new byte[BUFLEN];
		GHashLengths();
		FillReverse(theGHash, 0, BUFLEN, myResult);
		return myResult;
	}

	/// <summary>process lengths.</summary>
	private void GHashLengths() {
		/* Create reversed bigEndian buffer to keep it simple */
		byte[] myIn = new byte[BUFLEN];
		Pack.LongToBigEndian(Bytes.Size * unchecked((long)(theDataHasher.getBytesProcessed())), myIn, 0);
		Pack.LongToBigEndian(Bytes.Size * unchecked((long)(theAEADHasher.getBytesProcessed())), myIn, Longs.Bytes);
		/* hash value */
		GHASH(myIn);
	}

	/// <summary>perform the next GHASH step.</summary>
	/// <param name="pNext">the next value</param>
	private void GHASH(byte[] pNext) {
		XorBlock(theGHash, pNext);
		theMultiplier.MultiplyH(theGHash);
	}

	/// <summary>Byte reverse a buffer.</summary>
	/// <param name="pInput">the input buffer</param>
	/// <param name="pOffset">the offset</param>
	/// <param name="pLength">the length of data (&lt;= BUFLEN)</param>
	/// <param name="pOutput">the output buffer</param>
	private static void FillReverse(byte[] pInput, int pOffset, int pLength, byte[] pOutput) {
		/* Loop through the buffer */
		for (int i = 0, j = BUFLEN - 1; i < pLength; i++, j--) {
			/* Copy byte */
			pOutput[j] = pInput[pOffset + i];
		}
	}

	/// <summary>xor a full block buffer.</summary>
	/// <param name="pLeft">the left operand and result</param>
	/// <param name="pRight">the right operand</param>
	private static void XorBlock(byte[] pLeft, byte[] pRight) {
		/* Loop through the bytes */
		for (int i = 0; i < BUFLEN; i++) {
			pLeft[i] ^= pRight[i];
		}
	}

	/// <summary>xor a partial block buffer.</summary>
	/// <param name="pLeft">the left operand and result</param>
	/// <param name="pRight">the right operand</param>
	/// <param name="pOffset">the offset in the right operand</param>
	/// <param name="pLength">the length of data in the right operand</param>
	private static void XorBlock(byte[] pLeft, byte[] pRight, int pOffset, int pLength) {
		/* Loop through the bytes */
		for (int i = 0; i < pLength; i++) {
			pLeft[i] ^= pRight[i + pOffset];
		}
	}

	/// <summary>increment the counter.</summary>
	/// <param name="pCounter">the counter to increment</param>
	private static void IncrementCounter(byte[] pCounter) {
		/* Loop through the bytes incrementing counter */
		for (int i = 0; i < Integers.Bytes; i++) {
			if (++pCounter[i] != 0) {
				break;
			}
		}
	}

	/// <summary>multiply by X.</summary>
	/// <param name="pValue">the value to adjust</param>
	private static void MulX(byte[] pValue) {
		/* Loop through the bytes */
		byte myMask = unchecked((byte)(0));
		for (int i = 0; i < BUFLEN; i++) {
			byte myValue = pValue[i];
			pValue[i] = (byte)((((sbyte)myValue >> 1) & ~unchecked((sbyte)MASK)) | (sbyte)myMask);
			myMask = (myValue & 1) == 0 ? (byte)0 : MASK;
		}
		/* Xor in addition if last bit was set */
		if (myMask != 0) {
			pValue[0] ^= ADD;
		}
	}

	/// <summary>Derive Keys.</summary>
	/// <param name="pKey">the keyGeneration key</param>
	private void DeriveKeys(KeyParameter pKey) {
		/* Create the buffers */
		byte[] myIn = new byte[BUFLEN];
		byte[] myOut = new byte[BUFLEN];
		byte[] myResult = new byte[BUFLEN];
		byte[] myEncKey = new byte[pKey.KeyLength];
		/* Prepare for encryption */
		JavaSystem.Arraycopy(theNonce, 0, myIn, BUFLEN - NONCELEN, NONCELEN);
		theCipher.Init(true, pKey);
		/* Derive authentication key */
		int myOff = 0;
		theCipher.ProcessBlock(myIn, 0, myOut, 0);
		JavaSystem.Arraycopy(myOut, 0, myResult, myOff, HALFBUFLEN);
		myIn[0]++;
		myOff += HALFBUFLEN;
		theCipher.ProcessBlock(myIn, 0, myOut, 0);
		JavaSystem.Arraycopy(myOut, 0, myResult, myOff, HALFBUFLEN);
		/* Derive encryption key */
		myIn[0]++;
		myOff = 0;
		theCipher.ProcessBlock(myIn, 0, myOut, 0);
		JavaSystem.Arraycopy(myOut, 0, myEncKey, myOff, HALFBUFLEN);
		myIn[0]++;
		myOff += HALFBUFLEN;
		theCipher.ProcessBlock(myIn, 0, myOut, 0);
		JavaSystem.Arraycopy(myOut, 0, myEncKey, myOff, HALFBUFLEN);
		/* If we have a 32byte key */
		if (myEncKey.Length == BUFLEN << 1) {
			/* Derive remainder of encryption key */
			myIn[0]++;
			myOff += HALFBUFLEN;
			theCipher.ProcessBlock(myIn, 0, myOut, 0);
			JavaSystem.Arraycopy(myOut, 0, myEncKey, myOff, HALFBUFLEN);
			myIn[0]++;
			myOff += HALFBUFLEN;
			theCipher.ProcessBlock(myIn, 0, myOut, 0);
			JavaSystem.Arraycopy(myOut, 0, myEncKey, myOff, HALFBUFLEN);
		}
		/* Initialise the Cipher */
		theCipher.Init(true, new KeyParameter(myEncKey));
		/* Initialise the multiplier */
		FillReverse(myResult, 0, BUFLEN, myOut);
		MulX(myOut);
		theMultiplier.Init(myOut);
		theFlags |= INIT;
	}

	/// <summary>GCMSIVCache.</summary>
	internal partial class GcmSivCache : ByteArrayOutputStream {
		/// <summary>Constructor.</summary>
		internal GcmSivCache() {
		}

		/// <summary>Obtain the buffer.</summary>
		/// <returns>the buffer</returns>
		internal virtual byte[] GetBuffer() {
			return this.buf;
		}

		/// <summary>Clear the buffer.</summary>
		internal virtual void ClearBuffer() {
			Arrays.Fill(GetBuffer(), unchecked((byte)(0)));
		}
	}

	/// <summary>Hash Control.</summary>
	internal partial class GcmSivHasher {
		/// <summary>Cache.</summary>
		internal readonly byte[] theBuffer = new byte[BUFLEN];

		/// <summary>Single byte cache.</summary>
		internal readonly byte[] theByte = new byte[1];

		/// <summary>Count of active bytes in cache.</summary>
		internal int numActive;

		/// <summary>Count of hashed bytes.</summary>
		internal long numHashed;

		/// <summary>Obtain the count of bytes hashed.</summary>
		/// <returns>the count</returns>
		internal virtual ulong getBytesProcessed() {
			return unchecked((ulong)(numHashed));
		}

		/// <summary>Reset the hasher.</summary>
		internal virtual void Reset() {
			numActive = 0;
			numHashed = 0;
		}

		/// <summary>update hash.</summary>
		/// <param name="pByte">the byte</param>
		internal virtual void UpdateHash(byte pByte) {
			theByte[0] = pByte;
			UpdateHash(theByte, 0, 1);
		}

		/// <summary>update hash.</summary>
		/// <param name="pBuffer">the buffer</param>
		/// <param name="pOffset">the offset within the buffer</param>
		/// <param name="pLen">the length of data</param>
		internal virtual void UpdateHash(byte[] pBuffer, int pOffset, int pLen) {
			/* If we should process the cache */
			int mySpace = BUFLEN - numActive;
			int numProcessed = 0;
			int myRemaining = pLen;
			if (numActive > 0 && pLen >= mySpace) {
				/* Copy data into the cache and hash it */
				JavaSystem.Arraycopy(pBuffer, pOffset, theBuffer, numActive, mySpace);
				GcmSivBlockCipher.FillReverse(theBuffer, 0, BUFLEN, outer_.theReverse);
				outer_.GHASH(outer_.theReverse);
				/* Adjust counters */
				numProcessed += mySpace;
				myRemaining -= mySpace;
				numActive = 0;
			}
			/* While we have full blocks */
			while (myRemaining >= BUFLEN) {
				/* Access the next data */
				GcmSivBlockCipher.FillReverse(pBuffer, pOffset + numProcessed, BUFLEN, outer_.theReverse);
				outer_.GHASH(outer_.theReverse);
				/* Adjust counters */
				numProcessed += BUFLEN;
				myRemaining -= BUFLEN;
			}
			/* If we have remaining data */
			if (myRemaining > 0) {
				/* Copy data into the cache */
				JavaSystem.Arraycopy(pBuffer, pOffset + numProcessed, theBuffer, numActive, myRemaining);
				numActive += myRemaining;
			}
			/* Adjust the number of bytes processed */
			numHashed += pLen;
		}

		/// <summary>complete hash.</summary>
		internal virtual void completeHash() {
			/* If we have remaining data */
			if (numActive > 0) {
				/* Access the next data */
				Arrays.Fill(outer_.theReverse, unchecked((byte)(0)));
				GcmSivBlockCipher.FillReverse(theBuffer, 0, numActive, outer_.theReverse);
				/* hash value */
				outer_.GHASH(outer_.theReverse);
			}
		}

		public GcmSivHasher(GcmSivBlockCipher outer_) {
			this.outer_ = outer_;
		}

		internal readonly GcmSivBlockCipher outer_;
	}
}
