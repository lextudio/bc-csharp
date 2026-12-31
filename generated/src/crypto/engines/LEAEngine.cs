namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using Integers = Org.BouncyCastle.Utilities.Integers;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>LEA Cipher engine.</summary>
public partial class LeaEngine : IBlockCipher {
	/// <summary>Base number of rounds.</summary>
	private const int BASEROUNDS = 16;

	/// <summary>Number of words in state.</summary>
	private const int NUMWORDS = 4;

	/// <summary>Number of words in 128-bit key.</summary>
	private const int NUMWORDS128 = 4;

	/// <summary>Mask for mod 4.</summary>
	private const int MASK128 = NUMWORDS128 - 1;

	/// <summary>Number of words in 192-bit key.</summary>
	private const int NUMWORDS192 = 6;

	/// <summary>Number of words in 256-bit key.</summary>
	private const int NUMWORDS256 = 8;

	/// <summary>Mask for mod 8.</summary>
	private const int MASK256 = NUMWORDS256 - 1;

	/// <summary>BlockSize.</summary>
	private const int BLOCKSIZE = NUMWORDS * Integers.Bytes;

	/// <summary>keyIndex0.</summary>
	private const int KEY0 = 0;

	/// <summary>keyIndex1.</summary>
	private const int KEY1 = 1;

	/// <summary>keyIndex2.</summary>
	private const int KEY2 = 2;

	/// <summary>keyIndex3.</summary>
	private const int KEY3 = 3;

	/// <summary>keyIndex4.</summary>
	private const int KEY4 = 4;

	/// <summary>keyIndex5.</summary>
	private const int KEY5 = 5;

	/// <summary>Rotate1.</summary>
	private const int ROT1 = 1;

	/// <summary>Rotate3.</summary>
	private const int ROT3 = 3;

	/// <summary>Rotate5.</summary>
	private const int ROT5 = 5;

	/// <summary>Rotate6.</summary>
	private const int ROT6 = 6;

	/// <summary>Rotate9.</summary>
	private const int ROT9 = 9;

	/// <summary>Rotate11.</summary>
	private const int ROT11 = 11;

	/// <summary>Rotate13.</summary>
	private const int ROT13 = 13;

	/// <summary>Rotate17.</summary>
	private const int ROT17 = 17;

	/// <summary>Delta values.</summary>
	private static readonly int[] DELTA = new int[] { unchecked((int)0xc3efe9db), 0x44626b02, 0x79e27c8a, 0x78df30ec, 0x715ea49e, unchecked((int)0xc785da0a), unchecked((int)0xe04ef22a), unchecked((int)0xe5c40957) };

	/// <summary>The work buffer.</summary>
	private readonly int[] theBlock;

	/// <summary>The # of rounds.</summary>
	private int theRounds;

	/// <summary>The round keys.</summary>
	private int[][] theRoundKeys;

	/// <summary>Are we encrypting?</summary>
	private bool forEncryption;

	/// <summary>Constructor.</summary>
	public LeaEngine() {
		theBlock = new int[NUMWORDS];
	}

	public virtual void Init(bool pEncrypt, ICipherParameters pParams) {
		/* Reject invalid parameters */
		if (!(pParams is KeyParameter)) {
			throw new System.ArgumentException("Invalid parameter passed to LEA init - " + pParams.GetType().GetName());
		}
		/* Validate keyLength */
		byte[] myKey = ((KeyParameter)pParams).Key;
		int myKeyLen = myKey.Length;
		if ((((myKeyLen << 1) % BLOCKSIZE) != 0) || myKeyLen < BLOCKSIZE || myKeyLen > (BLOCKSIZE << 1)) {
			throw new System.ArgumentException("KeyBitSize must be 128, 192 or 256");
		}
		/* Generate the round keys */
		forEncryption = pEncrypt;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, myKeyLen * 8, pParams, Utils.GetPurpose(forEncryption)));
		GenerateRoundKeys(myKey);
	}

	public virtual void Reset() {
		/* NoOp */
	}

	public virtual string AlgorithmName {
		get {
			return "LEA";
		}
	}

	public virtual int GetBlockSize() {
		return BLOCKSIZE;
	}

	public virtual int ProcessBlock(byte[] pInput, int pInOff, byte[] pOutput, int pOutOff) {
		/* Check buffers */
		CheckBuffer(pInput, pInOff, false);
		CheckBuffer(pOutput, pOutOff, true);
		/* Perform the encryption/decryption */
		return forEncryption ? EncryptBlock(pInput, pInOff, pOutput, pOutOff) : DecryptBlock(pInput, pInOff, pOutput, pOutOff);
	}

	/// <summary>Obtain buffer length (allowing for null).</summary>
	/// <param name="pBuffer">the buffer</param>
	/// <returns>the length</returns>
	private static int BufLength(byte[] pBuffer) {
		return pBuffer == null ? 0 : pBuffer.Length;
	}

	/// <summary>Check buffer.</summary>
	/// <param name="pBuffer">the buffer</param>
	/// <param name="pOffset">the offset</param>
	/// <param name="pOutput">is this an output buffer?</param>
	private static void CheckBuffer(byte[] pBuffer, int pOffset, bool pOutput) {
		/* Access lengths */
		int myBufLen = BufLength(pBuffer);
		int myLast = pOffset + BLOCKSIZE;
		/* Check for negative values and buffer overflow */
		bool badLen = pOffset < 0 || myLast < 0;
		if (badLen || myLast > myBufLen) {
			throw pOutput ? (DataLengthException)(new OutputLengthException("Output buffer too short.")) : new DataLengthException("Input buffer too short.");
		}
	}

	/// <summary>Encrypt a block.</summary>
	/// <param name="pInput">the input buffer</param>
	/// <param name="pInOff">the input offset</param>
	/// <param name="pOutput">the output offset</param>
	/// <param name="pOutOff">the output offset</param>
	/// <returns>the bytes processed</returns>
	private int EncryptBlock(byte[] pInput, int pInOff, byte[] pOutput, int pOutOff) {
		/* Load the bytes into the block */
		Pack.LittleEndianToInt(pInput, pInOff, theBlock, 0, NUMWORDS);
		/* Loop through the rounds */
		for (int i = 0; i < theRounds; i++) {
			EncryptRound(i);
		}
		/* Output the bytes from the block */
		Pack.IntToLittleEndian(theBlock, pOutput, pOutOff);
		/* Return # of bytes processed */
		return BLOCKSIZE;
	}

	/// <summary>Encrypt a round.</summary>
	/// <param name="pRound">the round#</param>
	private void EncryptRound(int pRound) {
		int[] myKeys = theRoundKeys[pRound];
		int myIndex = (NUMWORDS - 1 + pRound) % NUMWORDS;
		int myNextIndex = LeftIndex(myIndex);
		theBlock[myIndex] = Ror32((theBlock[myNextIndex] ^ myKeys[KEY4]) + (theBlock[myIndex] ^ myKeys[KEY5]), ROT3);
		myIndex = myNextIndex;
		myNextIndex = LeftIndex(myIndex);
		theBlock[myIndex] = Ror32((theBlock[myNextIndex] ^ myKeys[KEY2]) + (theBlock[myIndex] ^ myKeys[KEY3]), ROT5);
		myIndex = myNextIndex;
		myNextIndex = LeftIndex(myIndex);
		theBlock[myIndex] = Rol32((theBlock[myNextIndex] ^ myKeys[KEY0]) + (theBlock[myIndex] ^ myKeys[KEY1]), ROT9);
	}

	/// <summary>Return the left of an index.</summary>
	/// <param name="pIndex">the index</param>
	/// <returns>the left of an index</returns>
	private static int LeftIndex(int pIndex) {
		return pIndex == 0 ? NUMWORDS - 1 : pIndex - 1;
	}

	/// <summary>Decrypt a block.</summary>
	/// <param name="pInput">the input buffer</param>
	/// <param name="pInOff">the input offset</param>
	/// <param name="pOutput">the output offset</param>
	/// <param name="pOutOff">the output offset</param>
	/// <returns>the bytes processed</returns>
	private int DecryptBlock(byte[] pInput, int pInOff, byte[] pOutput, int pOutOff) {
		/* Load the bytes into the block */
		Pack.LittleEndianToInt(pInput, pInOff, theBlock, 0, NUMWORDS);
		/* Loop through the rounds */
		for (int i = theRounds - 1; i >= 0; i--) {
			DecryptRound(i);
		}
		/* Output the bytes from the block */
		Pack.IntToLittleEndian(theBlock, pOutput, pOutOff);
		/* Return # of bytes processed */
		return BLOCKSIZE;
	}

	/// <summary>Decrypt a round.</summary>
	/// <param name="pRound">the round#</param>
	private void DecryptRound(int pRound) {
		int[] myKeys = theRoundKeys[pRound];
		int myPrevIndex = pRound % NUMWORDS;
		int myIndex = RightIndex(myPrevIndex);
		theBlock[myIndex] = (Ror32(theBlock[myIndex], ROT9) - (theBlock[myPrevIndex] ^ myKeys[KEY0])) ^ myKeys[KEY1];
		myPrevIndex = myIndex;
		myIndex = RightIndex(myIndex);
		theBlock[myIndex] = (Rol32(theBlock[myIndex], ROT5) - (theBlock[myPrevIndex] ^ myKeys[KEY2])) ^ myKeys[KEY3];
		myPrevIndex = myIndex;
		myIndex = RightIndex(myIndex);
		theBlock[myIndex] = (Rol32(theBlock[myIndex], ROT3) - (theBlock[myPrevIndex] ^ myKeys[KEY4])) ^ myKeys[KEY5];
	}

	/// <summary>Return the left of an index.</summary>
	/// <param name="pIndex">the index</param>
	/// <returns>the left of an index</returns>
	private static int RightIndex(int pIndex) {
		return pIndex == NUMWORDS - 1 ? 0 : pIndex + 1;
	}

	/// <summary>Generate the round keys.</summary>
	/// <param name="pKey">the key</param>
	private void GenerateRoundKeys(byte[] pKey) {
		/* Determine the rounds and allocate round keys */
		theRounds = (pKey.Length >> 1) + BASEROUNDS;
		theRoundKeys = Arrays.New<int>(theRounds, NUMWORDS192);
		int numWords = pKey.Length / Integers.Bytes;
		/* Create and initialise working array */
		int[] myT = new int[numWords];
		Pack.LittleEndianToInt(pKey, 0, myT, 0, numWords);
		/* Switch on number of words in the key */
		switch (numWords) {
		case NUMWORDS128:
			Generate128RoundKeys(myT);
			break;
		case NUMWORDS192:
			Generate192RoundKeys(myT);
			break;
		case NUMWORDS256:
		default:
			Generate256RoundKeys(myT);
			break;
		}
	}

	/// <summary>Generate the round keys from 128-bit key.</summary>
	/// <param name="pWork">the working keys</param>
	private void Generate128RoundKeys(int[] pWork) {
		for (int i = 0; i < theRounds; ++i) {
			int myDelta = Rol32(DELTA[i & MASK128], i);
			int j = 0;
			pWork[j] = Rol32(pWork[j++] + myDelta, ROT1);
			pWork[j] = Rol32(pWork[j] + Rol32(myDelta, j++), ROT3);
			pWork[j] = Rol32(pWork[j] + Rol32(myDelta, j++), ROT6);
			pWork[j] = Rol32(pWork[j] + Rol32(myDelta, j), ROT11);
			int[] myKeys = theRoundKeys[i];
			myKeys[KEY0] = pWork[KEY0];
			myKeys[KEY1] = pWork[KEY1];
			myKeys[KEY2] = pWork[KEY2];
			myKeys[KEY3] = pWork[KEY1];
			myKeys[KEY4] = pWork[KEY3];
			myKeys[KEY5] = pWork[KEY1];
		}
	}

	/// <summary>Generate the round keys from 192-bit key.</summary>
	/// <param name="pWork">the working keys</param>
	private void Generate192RoundKeys(int[] pWork) {
		for (int i = 0; i < theRounds; ++i) {
			int myDelta = Rol32(DELTA[i % NUMWORDS192], i);
			int j = 0;
			pWork[j] = Rol32(pWork[j] + Rol32(myDelta, j++), ROT1);
			pWork[j] = Rol32(pWork[j] + Rol32(myDelta, j++), ROT3);
			pWork[j] = Rol32(pWork[j] + Rol32(myDelta, j++), ROT6);
			pWork[j] = Rol32(pWork[j] + Rol32(myDelta, j++), ROT11);
			pWork[j] = Rol32(pWork[j] + Rol32(myDelta, j++), ROT13);
			pWork[j] = Rol32(pWork[j] + Rol32(myDelta, j++), ROT17);
			JavaSystem.Arraycopy(pWork, 0, theRoundKeys[i], 0, j);
		}
	}

	/// <summary>Generate the round keys from 256-bit key.</summary>
	/// <param name="pWork">the working keys</param>
	private void Generate256RoundKeys(int[] pWork) {
		int index = 0;
		for (int i = 0; i < theRounds; ++i) {
			int myDelta = Rol32(DELTA[i & MASK256], i);
			int[] myKeys = theRoundKeys[i];
			int j = 0;
			myKeys[j] = Rol32(pWork[index & MASK256] + myDelta, ROT1);
			pWork[index++ & MASK256] = myKeys[j++];
			myKeys[j] = Rol32(pWork[index & MASK256] + Rol32(myDelta, j), ROT3);
			pWork[index++ & MASK256] = myKeys[j++];
			myKeys[j] = Rol32(pWork[index & MASK256] + Rol32(myDelta, j), ROT6);
			pWork[index++ & MASK256] = myKeys[j++];
			myKeys[j] = Rol32(pWork[index & MASK256] + Rol32(myDelta, j), ROT11);
			pWork[index++ & MASK256] = myKeys[j++];
			myKeys[j] = Rol32(pWork[index & MASK256] + Rol32(myDelta, j), ROT13);
			pWork[index++ & MASK256] = myKeys[j++];
			myKeys[j] = Rol32(pWork[index & MASK256] + Rol32(myDelta, j), ROT17);
			pWork[index++ & MASK256] = myKeys[j];
		}
	}

	/// <summary>rotate left.</summary>
	/// <param name="pValue">the value to rotate</param>
	/// <param name="pBits">the # of bits to rotate</param>
	/// <returns>the rotated value</returns>
	private static int Rol32(int pValue, int pBits) {
		return (pValue << pBits) | (pValue >>> (Integers.Size - pBits));
	}

	/// <summary>rotate right.</summary>
	/// <param name="pValue">the value to rotate</param>
	/// <param name="pBits">the # of bits to rotate</param>
	/// <returns>the rotated value</returns>
	private static int Ror32(int pValue, int pBits) {
		return (pValue >>> pBits) | (pValue << (Integers.Size - pBits));
	}
}
