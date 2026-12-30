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

/*
 * LEA Cipher engine.
 */
public partial class LeaEngine : IBlockCipher {
	/*
	 * Base number of rounds.
	 */
	private const int BASEROUNDS = 16;

	/*
	 * Number of words in state.
	 */
	private const int NUMWORDS = 4;

	/*
	 * Number of words in 128-bit key.
	 */
	private const int NUMWORDS128 = 4;

	/*
	 * Mask for mod 4.
	 */
	private const int MASK128 = NUMWORDS128 - 1;

	/*
	 * Number of words in 192-bit key.
	 */
	private const int NUMWORDS192 = 6;

	/*
	 * Number of words in 256-bit key.
	 */
	private const int NUMWORDS256 = 8;

	/*
	 * Mask for mod 8.
	 */
	private const int MASK256 = NUMWORDS256 - 1;

	/*
	 * BlockSize.
	 */
	private const int BLOCKSIZE = NUMWORDS * Integers.BYTES;

	/*
	 * keyIndex0.
	 */
	private const int KEY0 = 0;

	/*
	 * keyIndex1.
	 */
	private const int KEY1 = 1;

	/*
	 * keyIndex2.
	 */
	private const int KEY2 = 2;

	/*
	 * keyIndex3.
	 */
	private const int KEY3 = 3;

	/*
	 * keyIndex4.
	 */
	private const int KEY4 = 4;

	/*
	 * keyIndex5.
	 */
	private const int KEY5 = 5;

	/*
	 * Rotate1.
	 */
	private const int ROT1 = 1;

	/*
	 * Rotate3.
	 */
	private const int ROT3 = 3;

	/*
	 * Rotate5.
	 */
	private const int ROT5 = 5;

	/*
	 * Rotate6.
	 */
	private const int ROT6 = 6;

	/*
	 * Rotate9.
	 */
	private const int ROT9 = 9;

	/*
	 * Rotate11.
	 */
	private const int ROT11 = 11;

	/*
	 * Rotate13.
	 */
	private const int ROT13 = 13;

	/*
	 * Rotate17.
	 */
	private const int ROT17 = 17;

	/*
	 * Delta values.
	 */
	private static readonly int[] DELTA = new int[] { unchecked((int)0xc3efe9db), 0x44626b02, 0x79e27c8a, 0x78df30ec, 0x715ea49e, unchecked((int)0xc785da0a), unchecked((int)0xe04ef22a), unchecked((int)0xe5c40957) };

	/*
	 * The work buffer.
	 */
	private readonly int[] theBlock;

	/*
	 * The # of rounds.
	 */
	private int theRounds;

	/*
	 * The round keys.
	 */
	private int[][] theRoundKeys;

	/*
	 * Are we encrypting?
	 */
	private bool forEncryption;

	/*
	 * Constructor.
	 */
	public LeaEngine() {
		theBlock = new int[NUMWORDS];
	}

	public virtual void Init(bool pEncrypt, ICipherParameters pParams) {
		/* Reject invalid parameters */
		if (!(pParams is KeyParameter)) {
			throw new System.ArgumentException("Invalid parameter passed to LEA init - " + pParams.GetType().GetName());
		}
		/* Validate keyLength */
		byte[] myKey = ((KeyParameter)pParams).GetKey();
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

	/*
	 * Obtain buffer length (allowing for null).
	 *
	 * @param pBuffer the buffer
	 * @return the length
	 */
	private static int BufLength(byte[] pBuffer) {
		return pBuffer == null ? 0 : pBuffer.Length;
	}

	/*
	 * Check buffer.
	 *
	 * @param pBuffer the buffer
	 * @param pOffset the offset
	 * @param pOutput is this an output buffer?
	 */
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

	/*
	 * Encrypt a block.
	 *
	 * @param pInput  the input buffer
	 * @param pInOff  the input offset
	 * @param pOutput the output offset
	 * @param pOutOff the output offset
	 * @return the bytes processed
	 */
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

	/*
	 * Encrypt a round.
	 *
	 * @param pRound the round#
	 */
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

	/*
	 * Return the left of an index.
	 *
	 * @param pIndex the index
	 * @return the left of an index
	 */
	private static int LeftIndex(int pIndex) {
		return pIndex == 0 ? NUMWORDS - 1 : pIndex - 1;
	}

	/*
	 * Decrypt a block.
	 *
	 * @param pInput  the input buffer
	 * @param pInOff  the input offset
	 * @param pOutput the output offset
	 * @param pOutOff the output offset
	 * @return the bytes processed
	 */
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

	/*
	 * Decrypt a round.
	 *
	 * @param pRound the round#
	 */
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

	/*
	 * Return the left of an index.
	 *
	 * @param pIndex the index
	 * @return the left of an index
	 */
	private static int RightIndex(int pIndex) {
		return pIndex == NUMWORDS - 1 ? 0 : pIndex + 1;
	}

	/*
	 * Generate the round keys.
	 *
	 * @param pKey the key
	 */
	private void GenerateRoundKeys(byte[] pKey) {
		/* Determine the rounds and allocate round keys */
		theRounds = (pKey.Length >> 1) + BASEROUNDS;
		theRoundKeys = Arrays.New<int>(theRounds, NUMWORDS192);
		int numWords = pKey.Length / Integers.BYTES;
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

	/*
	 * Generate the round keys from 128-bit key.
	 *
	 * @param pWork the working keys
	 */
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

	/*
	 * Generate the round keys from 192-bit key.
	 *
	 * @param pWork the working keys
	 */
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

	/*
	 * Generate the round keys from 256-bit key.
	 *
	 * @param pWork the working keys
	 */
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

	/*
	 * rotate left.
	 *
	 * @param pValue the value to rotate
	 * @param pBits  the # of bits to rotate
	 * @return the rotated value
	 */
	private static int Rol32(int pValue, int pBits) {
		return (pValue << pBits) | (pValue >>> (Integers.SIZE - pBits));
	}

	/*
	 * rotate right.
	 *
	 * @param pValue the value to rotate
	 * @param pBits  the # of bits to rotate
	 * @return the rotated value
	 */
	private static int Ror32(int pValue, int pBits) {
		return (pValue >>> pBits) | (pValue << (Integers.SIZE - pBits));
	}
}
