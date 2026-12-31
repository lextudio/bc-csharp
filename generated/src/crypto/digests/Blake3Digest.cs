namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Blake3Parameters = Org.BouncyCastle.Crypto.Parameters.Blake3Parameters;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Integers = Org.BouncyCastle.Utilities.Integers;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Blake3 implementation.</summary>
public partial class Blake3Digest : IExtendedDigest, IMemoable, IXof {
	/// <summary>Already outputting error.</summary>
	private const string ERR_OUTPUTTING = "Already outputting";

	/// <summary>Number of Words.</summary>
	private const int NUMWORDS = 8;

	/// <summary>Number of Rounds.</summary>
	private const int ROUNDS = 7;

	/// <summary>Buffer length.</summary>
	private const int BLOCKLEN = NUMWORDS * Integers.Bytes * 2;

	/// <summary>Chunk length.</summary>
	private const int CHUNKLEN = 1024;

	/// <summary>ChunkStart Flag.</summary>
	private const int CHUNKSTART = 1;

	/// <summary>ChunkEnd Flag.</summary>
	private const int CHUNKEND = 2;

	/// <summary>Parent Flag.</summary>
	private const int PARENT = 4;

	/// <summary>Root Flag.</summary>
	private const int ROOT = 8;

	/// <summary>KeyedHash Flag.</summary>
	private const int KEYEDHASH = 16;

	/// <summary>DeriveContext Flag.</summary>
	private const int DERIVECONTEXT = 32;

	/// <summary>DeriveKey Flag.</summary>
	private const int DERIVEKEY = 64;

	/// <summary>Chaining0 State Locations.</summary>
	private const int CHAINING0 = 0;

	/// <summary>Chaining1 State Location.</summary>
	private const int CHAINING1 = 1;

	/// <summary>Chaining2 State Location.</summary>
	private const int CHAINING2 = 2;

	/// <summary>Chaining3 State Location.</summary>
	private const int CHAINING3 = 3;

	/// <summary>Chaining4 State Location.</summary>
	private const int CHAINING4 = 4;

	/// <summary>Chaining5 State Location.</summary>
	private const int CHAINING5 = 5;

	/// <summary>Chaining6 State Location.</summary>
	private const int CHAINING6 = 6;

	/// <summary>Chaining7 State Location.</summary>
	private const int CHAINING7 = 7;

	/// <summary>IV0 State Locations.</summary>
	private const int IV0 = 8;

	/// <summary>IV1 State Location.</summary>
	private const int IV1 = 9;

	/// <summary>IV2 State Location.</summary>
	private const int IV2 = 10;

	/// <summary>IV3 State Location.</summary>
	private const int IV3 = 11;

	/// <summary>Count0 State Location.</summary>
	private const int COUNT0 = 12;

	/// <summary>Count1 State Location.</summary>
	private const int COUNT1 = 13;

	/// <summary>DataLen State Location.</summary>
	private const int DATALEN = 14;

	/// <summary>Flags State Location.</summary>
	private const int FLAGS = 15;

	/// <summary>Blake3 Initialization Vector.</summary>
	private static readonly int[] IV = new int[] { 0x6a09e667, unchecked((int)0xbb67ae85), 0x3c6ef372, unchecked((int)0xa54ff53a), 0x510e527f, unchecked((int)0x9b05688c), 0x1f83d9ab, 0x5be0cd19 };

	/// <summary>The byte input/output buffer.</summary>
	private readonly byte[] theBuffer = new byte[BLOCKLEN];

	/// <summary>The key.</summary>
	private readonly int[] theK = new int[NUMWORDS];

	/// <summary>The chaining value.</summary>
	private readonly int[] theChaining = new int[NUMWORDS];

	/// <summary>The state.</summary>
	private readonly int[] theV = new int[NUMWORDS << 1];

	/// <summary>The message Buffer.</summary>
	private readonly int[] theM = new int[NUMWORDS << 1];

	/// <summary>The chainingStack.</summary>
	private readonly Stack<object> theStack = new Stack<object>();

	/// <summary>The default digestLength.</summary>
	private readonly int theDigestLen;

	/// <summary>Are we outputting?</summary>
	private bool outputting;

	/// <summary>How many more bytes can we output?</summary>
	private long outputAvailable;

	/// <summary>The current mode.</summary>
	private int theMode;

	/// <summary>The output mode.</summary>
	private int theOutputMode;

	/// <summary>The output dataLen.</summary>
	private int theOutputDataLen;

	/// <summary>The block counter.</summary>
	private long theCounter;

	/// <summary>The # of bytes in the current block.</summary>
	private int theCurrBytes;

	/// <summary>The position of the next byte in the buffer.</summary>
	private int thePos;

	// digest purpose
	private readonly CryptoServicePurpose purpose;

	/// <summary>Constructor.</summary>
	public Blake3Digest() : this((BLOCKLEN >> 1) * 8) {
	}

	/// <summary>Constructor.</summary>
	/// <param name="pDigestSize">the default digest size (in bits)</param>
	public Blake3Digest(int pDigestSize) : this(pDigestSize > 100 ? pDigestSize : pDigestSize * 8, CryptoServicePurpose.Any) {
		// In aid of less confusion -this is to deal with the fact the
		// original checkin for this has the digest length in bytes
		// and every other digest we have doesn't....
	}

	/// <summary>Base constructor with purpose.</summary>
	/// <param name="pDigestSize">size of digest (in bits)</param>
	/// <param name="purpose">usage purpose.</param>
	public Blake3Digest(int pDigestSize, CryptoServicePurpose purpose) {
		this.purpose = purpose;
		theDigestLen = pDigestSize / 8;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, GetDigestSize() * 8, purpose));
		Init(null);
	}

	/// <summary>Constructor.</summary>
	/// <param name="pSource">the source digest.</param>
	public Blake3Digest(Blake3Digest pSource) {
		/* Copy default digest length */
		theDigestLen = pSource.theDigestLen;
		purpose = pSource.purpose;
		/* Initialise from source */
		Reset(pSource);
	}

	public virtual int ByteLength {
		get {
			return BLOCKLEN;
		}
	}

	public virtual string AlgorithmName {
		get {
			return "BLAKE3";
		}
	}

	public virtual int GetDigestSize() {
		return theDigestLen;
	}

	/// <summary>Initialise.</summary>
	/// <param name="pParams">the parameters.</param>
	public virtual void Init(Blake3Parameters pParams) {
		/* Access key/context */
		byte[] myKey = pParams == null ? null : pParams.GetKey();
		byte[] myContext = pParams == null ? null : pParams.GetContext();
		/* Reset the digest */
		Reset();
		/* If we have a key  */
		if (myKey != null) {
			/* Initialise with the key */
			InitKey(myKey);
			Arrays.Fill(myKey, unchecked((byte)(0)));
			/* else if we have a context */
		}
		else if (myContext != null) {
			/* Initialise for deriving context */
			InitNullKey();
			theMode = DERIVECONTEXT;
			/* Derive key from context */
			BlockUpdate(myContext, 0, myContext.Length);
			DoFinal(theBuffer, 0);
			InitKeyFromContext();
			Reset();
			/* Else init null key and reset mode */
		}
		else {
			InitNullKey();
			theMode = 0;
		}
	}

	public virtual void Update(byte b) {
		/* Check that we are not outputting */
		if (outputting) {
			throw new System.InvalidOperationException(ERR_OUTPUTTING);
		}
		/* If the buffer is full */
		int blockLen = theBuffer.Length;
		int remainingLength = blockLen - thePos;
		if (remainingLength == 0) {
			/* Process the buffer */
			CompressBlock(theBuffer, 0);
			/* Reset the buffer */
			Arrays.Fill(theBuffer, unchecked((byte)(0)));
			thePos = 0;
		}
		/* Store the byte */
		theBuffer[thePos] = b;
		thePos++;
	}

	public virtual void BlockUpdate(byte[] pMessage, int pOffset, int pLen) {
		/* Ignore null operation */
		if (pMessage == null || pLen == 0) {
			return;
		}
		/* Check that we are not outputting */
		if (outputting) {
			throw new System.InvalidOperationException(ERR_OUTPUTTING);
		}
		/* Process any bytes currently in the buffer */
		int remainingLen = 0;
		// left bytes of buffer
		if (thePos != 0) {
			/* Calculate space remaining in the buffer */
			remainingLen = BLOCKLEN - thePos;
			/* If there is sufficient space in the buffer */
			if (remainingLen >= pLen) {
				/* Copy data into buffer and return */
				JavaSystem.Arraycopy(pMessage, pOffset, theBuffer, thePos, pLen);
				thePos += pLen;
				return;
			}
			/* Fill the buffer */
			JavaSystem.Arraycopy(pMessage, pOffset, theBuffer, thePos, remainingLen);
			/* Process the buffer */
			CompressBlock(theBuffer, 0);
			/* Reset the buffer */
			thePos = 0;
			Arrays.Fill(theBuffer, unchecked((byte)(0)));
		}
		/* process all blocks except the last one */
		int messagePos;
		int blockWiseLastPos = pOffset + pLen - BLOCKLEN;
		for (messagePos = pOffset + remainingLen; messagePos < blockWiseLastPos; messagePos += BLOCKLEN) {
			/* Process the buffer */
			CompressBlock(pMessage, messagePos);
		}
		/* Fill the buffer with the remaining bytes of the message */
		int len = pLen - messagePos;
		JavaSystem.Arraycopy(pMessage, messagePos, theBuffer, 0, pOffset + len);
		thePos += pOffset + len;
	}

	public virtual int DoFinal(byte[] pOutput, int pOutOffset) {
		return OutputFinal(pOutput, pOutOffset, GetDigestSize());
	}

	public virtual int OutputFinal(byte[] pOut, int pOutOffset, int pOutLen) {
		/* Build the required output */
		int length = Output(pOut, pOutOffset, pOutLen);
		/* reset the underlying digest and return the length */
		Reset();
		return length;
	}

	public virtual int Output(byte[] pOut, int pOutOffset, int pOutLen) {
		if (pOutOffset > (pOut.Length - pOutLen)) {
			throw new OutputLengthException("output buffer too short");
		}
		/* If we have not started outputting yet */
		if (!outputting) {
			/* Process the buffer */
			CompressFinalBlock(thePos);
		}
		/* Reject if there is insufficient Xof remaining */
		if (pOutLen < 0 || (outputAvailable >= 0 && pOutLen > outputAvailable)) {
			throw new System.ArgumentException("Insufficient bytes remaining");
		}
		/* If we have some remaining data in the current buffer */
		int dataLeft = pOutLen;
		int outPos = pOutOffset;
		if (thePos < BLOCKLEN) {
			/* Copy data from current hash */
			int dataToCopy = JavaMath.Min(dataLeft, BLOCKLEN - thePos);
			JavaSystem.Arraycopy(theBuffer, thePos, pOut, outPos, dataToCopy);
			/* Adjust counters */
			thePos += dataToCopy;
			outPos += dataToCopy;
			dataLeft -= dataToCopy;
		}
		/* Loop until we have completed the request */
		while (dataLeft > 0) {
			/* Calculate the next block */
			NextOutputBlock();
			/* Copy data from current hash */
			int dataToCopy = JavaMath.Min(dataLeft, BLOCKLEN);
			JavaSystem.Arraycopy(theBuffer, 0, pOut, outPos, dataToCopy);
			/* Adjust counters */
			thePos += dataToCopy;
			outPos += dataToCopy;
			dataLeft -= dataToCopy;
		}
		/* Adjust outputAvailable */
		outputAvailable -= pOutLen;
		/* Return the number of bytes transferred */
		return pOutLen;
	}

	public virtual void Reset() {
		ResetBlockCount();
		thePos = 0;
		outputting = false;
		Arrays.Fill(theBuffer, unchecked((byte)(0)));
	}

	public virtual void Reset(IMemoable pSource) {
		/* Access source */
		Blake3Digest mySource = (Blake3Digest)pSource;
		/*  Reset counter */
		theCounter = mySource.theCounter;
		theCurrBytes = mySource.theCurrBytes;
		theMode = mySource.theMode;
		/* Reset output state */
		outputting = mySource.outputting;
		outputAvailable = mySource.outputAvailable;
		theOutputMode = mySource.theOutputMode;
		theOutputDataLen = mySource.theOutputDataLen;
		/* Copy state */
		JavaSystem.Arraycopy(mySource.theChaining, 0, theChaining, 0, theChaining.Length);
		JavaSystem.Arraycopy(mySource.theK, 0, theK, 0, theK.Length);
		JavaSystem.Arraycopy(mySource.theM, 0, theM, 0, theM.Length);
		/* Copy stack */
		theStack.Clear();
		for (Iterator<object> it = mySource.theStack.Iterator(); it.HasNext(); ) {
			theStack.Push(Arrays.Clone((int[])it.Next()));
		}
		/* Copy buffer */
		JavaSystem.Arraycopy(mySource.theBuffer, 0, theBuffer, 0, theBuffer.Length);
		thePos = mySource.thePos;
	}

	public virtual IMemoable Copy() {
		return new Blake3Digest(this);
	}

	/// <summary>Compress next block of the message.</summary>
	/// <param name="pMessage">the message buffer</param>
	/// <param name="pMsgPos">the position within the message buffer</param>
	private void CompressBlock(byte[] pMessage, int pMsgPos) {
		/* Initialise state and compress message */
		InitChunkBlock(BLOCKLEN, false);
		InitM(pMessage, pMsgPos);
		Compress();
		/* Adjust stack if we have completed a block */
		if (theCurrBytes == 0) {
			AdjustStack();
		}
	}

	/// <summary>Adjust the stack.</summary>
	private void AdjustStack() {
		/* Loop to combine blocks */
		long myCount = theCounter;
		while (myCount > 0) {
			/* Break loop if we are not combining */
			if ((myCount & 1) == 1) {
				break;
			}
			/* Build the message to be hashed */
			int[] myLeft = (int[])theStack.Pop();
			JavaSystem.Arraycopy(myLeft, 0, theM, 0, NUMWORDS);
			JavaSystem.Arraycopy(theChaining, 0, theM, NUMWORDS, NUMWORDS);
			/* Create parent block */
			InitParentBlock();
			Compress();
			/* Next block */
			myCount >>= 1;
		}
		/* Add back to the stack */
		theStack.Push(Arrays.CopyOf(theChaining, NUMWORDS));
	}

	/// <summary>Compress final block.</summary>
	/// <param name="pDataLen">the data length</param>
	private void CompressFinalBlock(int pDataLen) {
		/* Initialise state and compress message */
		InitChunkBlock(pDataLen, true);
		InitM(theBuffer, 0);
		Compress();
		/* Finalise stack */
		ProcessStack();
	}

	/// <summary>Process the stack.</summary>
	private void ProcessStack() {
		/* Finalise stack */
		while (!theStack.IsEmpty()) {
			/* Build the message to be hashed */
			int[] myLeft = (int[])theStack.Pop();
			JavaSystem.Arraycopy(myLeft, 0, theM, 0, NUMWORDS);
			JavaSystem.Arraycopy(theChaining, 0, theM, NUMWORDS, NUMWORDS);
			/* Create parent block */
			InitParentBlock();
			if (theStack.IsEmpty()) {
				SetRoot();
			}
			Compress();
		}
	}

	/// <summary>
	/// Perform compression: the seven rounds of the BLAKE3 compression function over theV, with the message words in
	/// theM, followed by the output transformation.
	/// </summary>
	/// <remarks>
	/// The state and message are worked on in local variables, with the fixed message permutation applied to them
	/// between rounds, so that the JIT can keep them in registers; theV receives the final state and theM is left
	/// unchanged.
	/// </remarks>
	private void Compress() {
		int[] v = theV;
		int[] m = theM;
		int v0 = v[0];
		int v1 = v[1];
		int v2 = v[2];
		int v3 = v[3];
		int v4 = v[4];
		int v5 = v[5];
		int v6 = v[6];
		int v7 = v[7];
		int v8 = v[8];
		int v9 = v[9];
		int v10 = v[10];
		int v11 = v[11];
		int v12 = v[12];
		int v13 = v[13];
		int v14 = v[14];
		int v15 = v[15];
		int m0 = m[0];
		int m1 = m[1];
		int m2 = m[2];
		int m3 = m[3];
		int m4 = m[4];
		int m5 = m[5];
		int m6 = m[6];
		int m7 = m[7];
		int m8 = m[8];
		int m9 = m[9];
		int m10 = m[10];
		int m11 = m[11];
		int m12 = m[12];
		int m13 = m[13];
		int m14 = m[14];
		int m15 = m[15];
		for (int round = 0; round < ROUNDS; round++) {
			/* Apply to columns of V */
			v0 += v4 + m0;
			v12 = Integers.RotateRight(v12 ^ v0, 16);
			v8 += v12;
			v4 = Integers.RotateRight(v4 ^ v8, 12);
			v0 += v4 + m1;
			v12 = Integers.RotateRight(v12 ^ v0, 8);
			v8 += v12;
			v4 = Integers.RotateRight(v4 ^ v8, 7);
			v1 += v5 + m2;
			v13 = Integers.RotateRight(v13 ^ v1, 16);
			v9 += v13;
			v5 = Integers.RotateRight(v5 ^ v9, 12);
			v1 += v5 + m3;
			v13 = Integers.RotateRight(v13 ^ v1, 8);
			v9 += v13;
			v5 = Integers.RotateRight(v5 ^ v9, 7);
			v2 += v6 + m4;
			v14 = Integers.RotateRight(v14 ^ v2, 16);
			v10 += v14;
			v6 = Integers.RotateRight(v6 ^ v10, 12);
			v2 += v6 + m5;
			v14 = Integers.RotateRight(v14 ^ v2, 8);
			v10 += v14;
			v6 = Integers.RotateRight(v6 ^ v10, 7);
			v3 += v7 + m6;
			v15 = Integers.RotateRight(v15 ^ v3, 16);
			v11 += v15;
			v7 = Integers.RotateRight(v7 ^ v11, 12);
			v3 += v7 + m7;
			v15 = Integers.RotateRight(v15 ^ v3, 8);
			v11 += v15;
			v7 = Integers.RotateRight(v7 ^ v11, 7);
			/* Apply to diagonals of V */
			v0 += v5 + m8;
			v15 = Integers.RotateRight(v15 ^ v0, 16);
			v10 += v15;
			v5 = Integers.RotateRight(v5 ^ v10, 12);
			v0 += v5 + m9;
			v15 = Integers.RotateRight(v15 ^ v0, 8);
			v10 += v15;
			v5 = Integers.RotateRight(v5 ^ v10, 7);
			v1 += v6 + m10;
			v12 = Integers.RotateRight(v12 ^ v1, 16);
			v11 += v12;
			v6 = Integers.RotateRight(v6 ^ v11, 12);
			v1 += v6 + m11;
			v12 = Integers.RotateRight(v12 ^ v1, 8);
			v11 += v12;
			v6 = Integers.RotateRight(v6 ^ v11, 7);
			v2 += v7 + m12;
			v13 = Integers.RotateRight(v13 ^ v2, 16);
			v8 += v13;
			v7 = Integers.RotateRight(v7 ^ v8, 12);
			v2 += v7 + m13;
			v13 = Integers.RotateRight(v13 ^ v2, 8);
			v8 += v13;
			v7 = Integers.RotateRight(v7 ^ v8, 7);
			v3 += v4 + m14;
			v14 = Integers.RotateRight(v14 ^ v3, 16);
			v9 += v14;
			v4 = Integers.RotateRight(v4 ^ v9, 12);
			v3 += v4 + m15;
			v14 = Integers.RotateRight(v14 ^ v3, 8);
			v9 += v14;
			v4 = Integers.RotateRight(v4 ^ v9, 7);
			/*
			 * Permute the message words for the next round: m'[i] = m[SIGMA[i]], with the BLAKE3 message
			 * permutation SIGMA = {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}.
			 */
			int t0 = m0;
			int t1 = m1;
			int t2 = m2;
			int t3 = m3;
			int t4 = m4;
			int t5 = m5;
			int t6 = m6;
			int t7 = m7;
			int t8 = m8;
			int t9 = m9;
			int t10 = m10;
			int t11 = m11;
			int t12 = m12;
			int t13 = m13;
			int t14 = m14;
			int t15 = m15;
			m0 = t2;
			m1 = t6;
			m2 = t3;
			m3 = t10;
			m4 = t7;
			m5 = t0;
			m6 = t4;
			m7 = t13;
			m8 = t1;
			m9 = t11;
			m10 = t12;
			m11 = t5;
			m12 = t9;
			m13 = t14;
			m14 = t15;
			m15 = t8;
		}
		v[0] = v0;
		v[1] = v1;
		v[2] = v2;
		v[3] = v3;
		v[4] = v4;
		v[5] = v5;
		v[6] = v6;
		v[7] = v7;
		v[8] = v8;
		v[9] = v9;
		v[10] = v10;
		v[11] = v11;
		v[12] = v12;
		v[13] = v13;
		v[14] = v14;
		v[15] = v15;
		AdjustChaining();
	}

	/// <summary>Initialise M from message.</summary>
	/// <param name="pMessage">the source message</param>
	/// <param name="pMsgPos">the message position</param>
	private void InitM(byte[] pMessage, int pMsgPos) {
		/* Copy message bytes into word array */
		Pack.LittleEndianToInt(pMessage, pMsgPos, theM);
	}

	/// <summary>Adjust Chaining after compression.</summary>
	private void AdjustChaining() {
		/* If we are outputting */
		if (outputting) {
			/* Adjust full state */
			for (int i = 0; i < NUMWORDS; i++) {
				theV[i] ^= theV[i + NUMWORDS];
				theV[i + NUMWORDS] ^= theChaining[i];
			}
			/* Output state to buffer */
			Pack.IntToLittleEndian(theV, theBuffer, 0);
			thePos = 0;
			/* Else just build chain value */
		}
		else {
			/* Combine V into Chaining */
			for (int i = 0; i < NUMWORDS; i++) {
				theChaining[i] = theV[i] ^ theV[i + NUMWORDS];
			}
		}
	}

	/// <summary>Initialise null key.</summary>
	private void InitNullKey() {
		JavaSystem.Arraycopy(IV, 0, theK, 0, NUMWORDS);
	}

	/// <summary>Initialise key.</summary>
	/// <param name="pKey">the keyBytes</param>
	private void InitKey(byte[] pKey) {
		/* Copy message bytes into word array */
		Pack.LittleEndianToInt(pKey, 0, theK);
		theMode = KEYEDHASH;
	}

	/// <summary>Initialise key from context.</summary>
	private void InitKeyFromContext() {
		JavaSystem.Arraycopy(theV, 0, theK, 0, NUMWORDS);
		theMode = DERIVEKEY;
	}

	/// <summary>Initialise chunk block.</summary>
	/// <param name="pDataLen">the dataLength</param>
	/// <param name="pFinal">is this the final chunk?</param>
	private void InitChunkBlock(int pDataLen, bool pFinal) {
		/* Initialise the block */
		JavaSystem.Arraycopy(theCurrBytes == 0 ? theK : theChaining, 0, theV, 0, NUMWORDS);
		JavaSystem.Arraycopy(IV, 0, theV, NUMWORDS, NUMWORDS >> 1);
		theV[COUNT0] = (int)theCounter;
		theV[COUNT1] = (int)(theCounter >> Integers.Size);
		theV[DATALEN] = pDataLen;
		theV[FLAGS] = theMode + (theCurrBytes == 0 ? CHUNKSTART : 0) + (pFinal ? CHUNKEND : 0);
		/* * Adjust block count */
		theCurrBytes += pDataLen;
		if (theCurrBytes >= CHUNKLEN) {
			IncrementBlockCount();
			theV[FLAGS] |= CHUNKEND;
		}
		/* If we are single chunk */
		if (pFinal && theStack.IsEmpty()) {
			SetRoot();
		}
	}

	/// <summary>Initialise parent block.</summary>
	private void InitParentBlock() {
		/* Initialise the block */
		JavaSystem.Arraycopy(theK, 0, theV, 0, NUMWORDS);
		JavaSystem.Arraycopy(IV, 0, theV, NUMWORDS, NUMWORDS >> 1);
		theV[COUNT0] = 0;
		theV[COUNT1] = 0;
		theV[DATALEN] = BLOCKLEN;
		theV[FLAGS] = theMode | PARENT;
	}

	/// <summary>Initialise output block.</summary>
	private void NextOutputBlock() {
		/* Increment the counter */
		theCounter++;
		/* Initialise the block */
		JavaSystem.Arraycopy(theChaining, 0, theV, 0, NUMWORDS);
		JavaSystem.Arraycopy(IV, 0, theV, NUMWORDS, NUMWORDS >> 1);
		theV[COUNT0] = (int)theCounter;
		theV[COUNT1] = (int)(theCounter >> Integers.Size);
		theV[DATALEN] = theOutputDataLen;
		theV[FLAGS] = theOutputMode;
		/* Generate output */
		Compress();
	}

	/// <summary>IncrementBlockCount.</summary>
	private void IncrementBlockCount() {
		theCounter++;
		theCurrBytes = 0;
	}

	/// <summary>ResetBlockCount.</summary>
	private void ResetBlockCount() {
		theCounter = 0;
		theCurrBytes = 0;
	}

	/// <summary>Set root indication.</summary>
	private void SetRoot() {
		theV[FLAGS] |= ROOT;
		theOutputMode = theV[FLAGS];
		theOutputDataLen = theV[DATALEN];
		theCounter = 0;
		outputting = true;
		outputAvailable = -1;
		JavaSystem.Arraycopy(theV, 0, theChaining, 0, NUMWORDS);
	}
}
