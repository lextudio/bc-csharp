namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class Dstu7624Engine : IBlockCipher {
	private long[] internalState;

	private long[] workingKey;

	private long[][] roundKeys;

	/* Number of 64-bit words in block */
	private int wordsInBlock;

	/* Number of 64-bit words in key */
	private int wordsInKey;

	/* Number of encryption rounds depending on key length */
	private const int ROUNDS_128 = 10;

	private const int ROUNDS_256 = 14;

	private const int ROUNDS_512 = 18;

	private int roundsAmount;

	private bool forEncryption;

	public Dstu7624Engine(int blockBitLength) {
		/* DSTU7624 supports 128 | 256 | 512 key/block sizes */
		if (blockBitLength != 128 && blockBitLength != 256 && blockBitLength != 512) {
			throw new System.ArgumentException("unsupported block length: only 128/256/512 are allowed");
		}
		wordsInBlock = blockBitLength >>> 6;
		internalState = new long[wordsInBlock];
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (!(@params is KeyParameter)) {
			throw new System.ArgumentException("Invalid parameter passed to DSTU7624Engine init");
		}
		this.forEncryption = forEncryption;
		byte[] keyBytes = ((KeyParameter)@params).GetKey();
		int keyBitLength = keyBytes.Length << 3;
		int blockBitLength = wordsInBlock << 6;
		if (keyBitLength != 128 && keyBitLength != 256 && keyBitLength != 512) {
			throw new System.ArgumentException("unsupported key length: only 128/256/512 are allowed");
		}
		/* Limitations on key lengths depending on block lengths. See table 6.1 in standard */
		if (keyBitLength != blockBitLength && keyBitLength != (2 * blockBitLength)) {
			throw new System.ArgumentException("Unsupported key length");
		}
		switch (keyBitLength) {
		case 128:
			roundsAmount = ROUNDS_128;
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 128, @params, Utils.GetPurpose(forEncryption)));
			break;
		case 256:
			roundsAmount = ROUNDS_256;
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 256, @params, Utils.GetPurpose(forEncryption)));
			break;
		case 512:
			roundsAmount = ROUNDS_512;
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 256, @params, Utils.GetPurpose(forEncryption)));
			break;
		}
		wordsInKey = keyBitLength >>> 6;
		/* +1 round key as defined in standard */
		roundKeys = new long[roundsAmount + 1][];
		for (int roundKeyIndex = 0; roundKeyIndex < roundKeys.Length; roundKeyIndex++) {
			roundKeys[roundKeyIndex] = new long[wordsInBlock];
		}
		workingKey = new long[wordsInKey];
		if (keyBytes.Length != (keyBitLength >>> 3)) {
			throw new System.ArgumentException("Invalid key parameter passed to DSTU7624Engine init");
		}
		/* Unpack encryption key bytes to words */
		Pack.LittleEndianToLong(keyBytes, 0, workingKey);
		long[] tempKeys = new long[wordsInBlock];
		/* KSA in DSTU7624 is strengthened to mitigate known weaknesses in AES KSA (eprint.iacr.org/2012/260.pdf) */
		WorkingKeyExpandKT(workingKey, tempKeys);
		WorkingKeyExpandEven(workingKey, tempKeys);
		WorkingKeyExpandOdd();
	}

	public virtual string AlgorithmName {
		get {
			return "DSTU7624";
		}
	}

	public virtual int GetBlockSize() {
		return wordsInBlock << 3;
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (workingKey == null) {
			throw new System.InvalidOperationException("DSTU7624Engine not initialised");
		}
		if (inOff + GetBlockSize() > @in.Length) {
			throw new DataLengthException("Input buffer too short");
		}
		if (outOff + GetBlockSize() > @out.Length) {
			throw new OutputLengthException("Output buffer too short");
		}
		if (forEncryption) {
			/* Encrypt */
			switch (wordsInBlock) {
			case 2:
				{
					EncryptBlock_128(@in, inOff, @out, outOff);
					break;
				}
			default:
				{
					Pack.LittleEndianToLong(@in, inOff, internalState);
					AddRoundKey(0);
					for (int round = 0; ; ) {
						SubBytes();
						ShiftRows();
						MixColumns();
						if (++round == roundsAmount) {
							break;
						}
						XorRoundKey(round);
					}
					AddRoundKey(roundsAmount);
					Pack.LongToLittleEndian(internalState, @out, outOff);
					break;
				}
			}
		}
		else {
			/* Decrypt */
			switch (wordsInBlock) {
			case 2:
				{
					DecryptBlock_128(@in, inOff, @out, outOff);
					break;
				}
			default:
				{
					Pack.LittleEndianToLong(@in, inOff, internalState);
					SubRoundKey(roundsAmount);
					for (int round = roundsAmount; ; ) {
						MixColumnsInv();
						InvShiftRows();
						InvSubBytes();
						if (--round == 0) {
							break;
						}
						XorRoundKey(round);
					}
					SubRoundKey(0);
					Pack.LongToLittleEndian(internalState, @out, outOff);
					break;
				}
			}
		}
		return GetBlockSize();
	}

	public virtual void Reset() {
		Arrays.Fill((ulong[])(object)(internalState), unchecked((ulong)(0)));
	}

	private void AddRoundKey(int round) {
		long[] roundKey = roundKeys[round];
		for (int i = 0; i < wordsInBlock; ++i) {
			internalState[i] += roundKey[i];
		}
	}

	private void SubRoundKey(int round) {
		long[] roundKey = roundKeys[round];
		for (int i = 0; i < wordsInBlock; ++i) {
			internalState[i] -= roundKey[i];
		}
	}

	private void XorRoundKey(int round) {
		long[] roundKey = roundKeys[round];
		for (int i = 0; i < wordsInBlock; ++i) {
			internalState[i] ^= roundKey[i];
		}
	}

	private void WorkingKeyExpandKT(long[] workingKey, long[] tempKeys) {
		long[] k0 = new long[wordsInBlock];
		long[] k1 = new long[wordsInBlock];
		internalState = new long[wordsInBlock];
		internalState[0] += wordsInBlock + wordsInKey + 1;
		if (wordsInBlock == wordsInKey) {
			JavaSystem.Arraycopy(workingKey, 0, k0, 0, k0.Length);
			JavaSystem.Arraycopy(workingKey, 0, k1, 0, k1.Length);
		}
		else {
			JavaSystem.Arraycopy(workingKey, 0, k0, 0, wordsInBlock);
			JavaSystem.Arraycopy(workingKey, wordsInBlock, k1, 0, wordsInBlock);
		}
		for (int wordIndex = 0; wordIndex < internalState.Length; wordIndex++) {
			internalState[wordIndex] += k0[wordIndex];
		}
		SubBytes();
		ShiftRows();
		MixColumns();
		for (int wordIndex = 0; wordIndex < internalState.Length; wordIndex++) {
			internalState[wordIndex] ^= k1[wordIndex];
		}
		SubBytes();
		ShiftRows();
		MixColumns();
		for (int wordIndex = 0; wordIndex < internalState.Length; wordIndex++) {
			internalState[wordIndex] += k0[wordIndex];
		}
		SubBytes();
		ShiftRows();
		MixColumns();
		JavaSystem.Arraycopy(internalState, 0, tempKeys, 0, wordsInBlock);
	}

	private void WorkingKeyExpandEven(long[] workingKey, long[] tempKey) {
		long[] initialData = new long[wordsInKey];
		long[] tempRoundKey = new long[wordsInBlock];
		int round = 0;
		JavaSystem.Arraycopy(workingKey, 0, initialData, 0, wordsInKey);
		long tmv = 0x0001000100010001L;
		while (true) {
			for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++) {
				tempRoundKey[wordIndex] = tempKey[wordIndex] + tmv;
			}
			for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++) {
				internalState[wordIndex] = initialData[wordIndex] + tempRoundKey[wordIndex];
			}
			SubBytes();
			ShiftRows();
			MixColumns();
			for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++) {
				internalState[wordIndex] ^= tempRoundKey[wordIndex];
			}
			SubBytes();
			ShiftRows();
			MixColumns();
			for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++) {
				internalState[wordIndex] += tempRoundKey[wordIndex];
			}
			JavaSystem.Arraycopy(internalState, 0, roundKeys[round], 0, wordsInBlock);
			if (roundsAmount == round) {
				break;
			}
			if (wordsInBlock != wordsInKey) {
				round += 2;
				tmv <<= 1;
				for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++) {
					tempRoundKey[wordIndex] = tempKey[wordIndex] + tmv;
				}
				for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++) {
					internalState[wordIndex] = initialData[wordsInBlock + wordIndex] + tempRoundKey[wordIndex];
				}
				SubBytes();
				ShiftRows();
				MixColumns();
				for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++) {
					internalState[wordIndex] ^= tempRoundKey[wordIndex];
				}
				SubBytes();
				ShiftRows();
				MixColumns();
				for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++) {
					internalState[wordIndex] += tempRoundKey[wordIndex];
				}
				JavaSystem.Arraycopy(internalState, 0, roundKeys[round], 0, wordsInBlock);
				if (roundsAmount == round) {
					break;
				}
			}
			round += 2;
			tmv <<= 1;
			long temp = initialData[0];
			for (int i = 1; i < initialData.Length; ++i) {
				initialData[i - 1] = initialData[i];
			}
			initialData[initialData.Length - 1] = temp;
		}
	}

	private void WorkingKeyExpandOdd() {
		for (int roundIndex = 1; roundIndex < roundsAmount; roundIndex += 2) {
			RotateLeft(roundKeys[roundIndex - 1], roundKeys[roundIndex]);
		}
	}

	private void DecryptBlock_128(byte[] @in, int inOff, byte[] @out, int outOff) {
		long c0 = Pack.LittleEndianToLong(@in, inOff);
		long c1 = Pack.LittleEndianToLong(@in, inOff + 8);
		long[] roundKey = roundKeys[roundsAmount];
		c0 -= roundKey[0];
		c1 -= roundKey[1];
		for (int round = roundsAmount; ; ) {
			c0 = MixColumnInv(c0);
			c1 = MixColumnInv(c1);
			int lo0 = (int)c0;
			int hi0 = (int)(c0 >>> 32);
			int lo1 = (int)c1;
			int hi1 = (int)(c1 >>> 32);
			{
				byte t0 = T0[lo0 & 0xFF];
				byte t1 = T1[(lo0 >>> 8) & 0xFF];
				byte t2 = T2[(lo0 >>> 16) & 0xFF];
				byte t3 = T3[lo0 >>> 24];
				lo0 = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)(sbyte)t3 << 24);
				byte t4 = T0[hi1 & 0xFF];
				byte t5 = T1[(hi1 >>> 8) & 0xFF];
				byte t6 = T2[(hi1 >>> 16) & 0xFF];
				byte t7 = T3[hi1 >>> 24];
				hi1 = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)(sbyte)t7 << 24);
				c0 = (lo0 & 0xFFFFFFFFL) | ((long)hi1 << 32);
			}
			{
				byte t0 = T0[lo1 & 0xFF];
				byte t1 = T1[(lo1 >>> 8) & 0xFF];
				byte t2 = T2[(lo1 >>> 16) & 0xFF];
				byte t3 = T3[lo1 >>> 24];
				lo1 = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)(sbyte)t3 << 24);
				byte t4 = T0[hi0 & 0xFF];
				byte t5 = T1[(hi0 >>> 8) & 0xFF];
				byte t6 = T2[(hi0 >>> 16) & 0xFF];
				byte t7 = T3[hi0 >>> 24];
				hi0 = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)(sbyte)t7 << 24);
				c1 = (lo1 & 0xFFFFFFFFL) | ((long)hi0 << 32);
			}
			if (--round == 0) {
				break;
			}
			roundKey = roundKeys[round];
			c0 ^= roundKey[0];
			c1 ^= roundKey[1];
		}
		roundKey = roundKeys[0];
		c0 -= roundKey[0];
		c1 -= roundKey[1];
		Pack.LongToLittleEndian(c0, @out, outOff);
		Pack.LongToLittleEndian(c1, @out, outOff + 8);
	}

	private void EncryptBlock_128(byte[] @in, int inOff, byte[] @out, int outOff) {
		long c0 = Pack.LittleEndianToLong(@in, inOff);
		long c1 = Pack.LittleEndianToLong(@in, inOff + 8);
		long[] roundKey = roundKeys[0];
		c0 += roundKey[0];
		c1 += roundKey[1];
		for (int round = 0; ; ) {
			int lo0 = (int)c0;
			int hi0 = (int)(c0 >>> 32);
			int lo1 = (int)c1;
			int hi1 = (int)(c1 >>> 32);
			{
				byte t0 = S0[lo0 & 0xFF];
				byte t1 = S1[(lo0 >>> 8) & 0xFF];
				byte t2 = S2[(lo0 >>> 16) & 0xFF];
				byte t3 = S3[lo0 >>> 24];
				lo0 = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)(sbyte)t3 << 24);
				byte t4 = S0[hi1 & 0xFF];
				byte t5 = S1[(hi1 >>> 8) & 0xFF];
				byte t6 = S2[(hi1 >>> 16) & 0xFF];
				byte t7 = S3[hi1 >>> 24];
				hi1 = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)(sbyte)t7 << 24);
				c0 = (lo0 & 0xFFFFFFFFL) | ((long)hi1 << 32);
			}
			{
				byte t0 = S0[lo1 & 0xFF];
				byte t1 = S1[(lo1 >>> 8) & 0xFF];
				byte t2 = S2[(lo1 >>> 16) & 0xFF];
				byte t3 = S3[lo1 >>> 24];
				lo1 = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)(sbyte)t3 << 24);
				byte t4 = S0[hi0 & 0xFF];
				byte t5 = S1[(hi0 >>> 8) & 0xFF];
				byte t6 = S2[(hi0 >>> 16) & 0xFF];
				byte t7 = S3[hi0 >>> 24];
				hi0 = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)(sbyte)t7 << 24);
				c1 = (lo1 & 0xFFFFFFFFL) | ((long)hi0 << 32);
			}
			c0 = MixColumn(c0);
			c1 = MixColumn(c1);
			if (++round == roundsAmount) {
				break;
			}
			roundKey = roundKeys[round];
			c0 ^= roundKey[0];
			c1 ^= roundKey[1];
		}
		roundKey = roundKeys[roundsAmount];
		c0 += roundKey[0];
		c1 += roundKey[1];
		Pack.LongToLittleEndian(c0, @out, outOff);
		Pack.LongToLittleEndian(c1, @out, outOff + 8);
	}

	private void SubBytes() {
		for (int i = 0; i < wordsInBlock; i++) {
			long u = internalState[i];
			int lo = (int)u;
			int hi = (int)(u >>> 32);
			byte t0 = S0[lo & 0xFF];
			byte t1 = S1[(lo >>> 8) & 0xFF];
			byte t2 = S2[(lo >>> 16) & 0xFF];
			byte t3 = S3[lo >>> 24];
			lo = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)(sbyte)t3 << 24);
			byte t4 = S0[hi & 0xFF];
			byte t5 = S1[(hi >>> 8) & 0xFF];
			byte t6 = S2[(hi >>> 16) & 0xFF];
			byte t7 = S3[hi >>> 24];
			hi = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)(sbyte)t7 << 24);
			internalState[i] = (lo & 0xFFFFFFFFL) | ((long)hi << 32);
		}
	}

	private void InvSubBytes() {
		for (int i = 0; i < wordsInBlock; i++) {
			long u = internalState[i];
			int lo = (int)u;
			int hi = (int)(u >>> 32);
			byte t0 = T0[lo & 0xFF];
			byte t1 = T1[(lo >>> 8) & 0xFF];
			byte t2 = T2[(lo >>> 16) & 0xFF];
			byte t3 = T3[lo >>> 24];
			lo = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)(sbyte)t3 << 24);
			byte t4 = T0[hi & 0xFF];
			byte t5 = T1[(hi >>> 8) & 0xFF];
			byte t6 = T2[(hi >>> 16) & 0xFF];
			byte t7 = T3[hi >>> 24];
			hi = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)(sbyte)t7 << 24);
			internalState[i] = (lo & 0xFFFFFFFFL) | ((long)hi << 32);
		}
	}

	private void ShiftRows() {
		switch (wordsInBlock) {
		case 2:
			{
				long c0 = internalState[0];
				long c1 = internalState[1];
				long d;
				d = (c0 ^ c1) & unchecked((long)0xFFFFFFFF00000000UL);
				c0 ^= d;
				c1 ^= d;
				internalState[0] = c0;
				internalState[1] = c1;
				break;
			}
		case 4:
			{
				long c0 = internalState[0];
				long c1 = internalState[1];
				long c2 = internalState[2];
				long c3 = internalState[3];
				long d;
				d = (c0 ^ c2) & unchecked((long)0xFFFFFFFF00000000UL);
				c0 ^= d;
				c2 ^= d;
				d = (c1 ^ c3) & 0x0000FFFFFFFF0000L;
				c1 ^= d;
				c3 ^= d;
				d = (c0 ^ c1) & unchecked((long)0xFFFF0000FFFF0000UL);
				c0 ^= d;
				c1 ^= d;
				d = (c2 ^ c3) & unchecked((long)0xFFFF0000FFFF0000UL);
				c2 ^= d;
				c3 ^= d;
				internalState[0] = c0;
				internalState[1] = c1;
				internalState[2] = c2;
				internalState[3] = c3;
				break;
			}
		case 8:
			{
				long c0 = internalState[0];
				long c1 = internalState[1];
				long c2 = internalState[2];
				long c3 = internalState[3];
				long c4 = internalState[4];
				long c5 = internalState[5];
				long c6 = internalState[6];
				long c7 = internalState[7];
				long d;
				d = (c0 ^ c4) & unchecked((long)0xFFFFFFFF00000000UL);
				c0 ^= d;
				c4 ^= d;
				d = (c1 ^ c5) & 0x00FFFFFFFF000000L;
				c1 ^= d;
				c5 ^= d;
				d = (c2 ^ c6) & 0x0000FFFFFFFF0000L;
				c2 ^= d;
				c6 ^= d;
				d = (c3 ^ c7) & 0x000000FFFFFFFF00L;
				c3 ^= d;
				c7 ^= d;
				d = (c0 ^ c2) & unchecked((long)0xFFFF0000FFFF0000UL);
				c0 ^= d;
				c2 ^= d;
				d = (c1 ^ c3) & 0x00FFFF0000FFFF00L;
				c1 ^= d;
				c3 ^= d;
				d = (c4 ^ c6) & unchecked((long)0xFFFF0000FFFF0000UL);
				c4 ^= d;
				c6 ^= d;
				d = (c5 ^ c7) & 0x00FFFF0000FFFF00L;
				c5 ^= d;
				c7 ^= d;
				d = (c0 ^ c1) & unchecked((long)0xFF00FF00FF00FF00UL);
				c0 ^= d;
				c1 ^= d;
				d = (c2 ^ c3) & unchecked((long)0xFF00FF00FF00FF00UL);
				c2 ^= d;
				c3 ^= d;
				d = (c4 ^ c5) & unchecked((long)0xFF00FF00FF00FF00UL);
				c4 ^= d;
				c5 ^= d;
				d = (c6 ^ c7) & unchecked((long)0xFF00FF00FF00FF00UL);
				c6 ^= d;
				c7 ^= d;
				internalState[0] = c0;
				internalState[1] = c1;
				internalState[2] = c2;
				internalState[3] = c3;
				internalState[4] = c4;
				internalState[5] = c5;
				internalState[6] = c6;
				internalState[7] = c7;
				break;
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported block length: only 128/256/512 are allowed");
			}
		}
	}

	private void InvShiftRows() {
		switch (wordsInBlock) {
		case 2:
			{
				long c0 = internalState[0];
				long c1 = internalState[1];
				long d;
				d = (c0 ^ c1) & unchecked((long)0xFFFFFFFF00000000UL);
				c0 ^= d;
				c1 ^= d;
				internalState[0] = c0;
				internalState[1] = c1;
				break;
			}
		case 4:
			{
				long c0 = internalState[0];
				long c1 = internalState[1];
				long c2 = internalState[2];
				long c3 = internalState[3];
				long d;
				d = (c0 ^ c1) & unchecked((long)0xFFFF0000FFFF0000UL);
				c0 ^= d;
				c1 ^= d;
				d = (c2 ^ c3) & unchecked((long)0xFFFF0000FFFF0000UL);
				c2 ^= d;
				c3 ^= d;
				d = (c0 ^ c2) & unchecked((long)0xFFFFFFFF00000000UL);
				c0 ^= d;
				c2 ^= d;
				d = (c1 ^ c3) & 0x0000FFFFFFFF0000L;
				c1 ^= d;
				c3 ^= d;
				internalState[0] = c0;
				internalState[1] = c1;
				internalState[2] = c2;
				internalState[3] = c3;
				break;
			}
		case 8:
			{
				long c0 = internalState[0];
				long c1 = internalState[1];
				long c2 = internalState[2];
				long c3 = internalState[3];
				long c4 = internalState[4];
				long c5 = internalState[5];
				long c6 = internalState[6];
				long c7 = internalState[7];
				long d;
				d = (c0 ^ c1) & unchecked((long)0xFF00FF00FF00FF00UL);
				c0 ^= d;
				c1 ^= d;
				d = (c2 ^ c3) & unchecked((long)0xFF00FF00FF00FF00UL);
				c2 ^= d;
				c3 ^= d;
				d = (c4 ^ c5) & unchecked((long)0xFF00FF00FF00FF00UL);
				c4 ^= d;
				c5 ^= d;
				d = (c6 ^ c7) & unchecked((long)0xFF00FF00FF00FF00UL);
				c6 ^= d;
				c7 ^= d;
				d = (c0 ^ c2) & unchecked((long)0xFFFF0000FFFF0000UL);
				c0 ^= d;
				c2 ^= d;
				d = (c1 ^ c3) & 0x00FFFF0000FFFF00L;
				c1 ^= d;
				c3 ^= d;
				d = (c4 ^ c6) & unchecked((long)0xFFFF0000FFFF0000UL);
				c4 ^= d;
				c6 ^= d;
				d = (c5 ^ c7) & 0x00FFFF0000FFFF00L;
				c5 ^= d;
				c7 ^= d;
				d = (c0 ^ c4) & unchecked((long)0xFFFFFFFF00000000UL);
				c0 ^= d;
				c4 ^= d;
				d = (c1 ^ c5) & 0x00FFFFFFFF000000L;
				c1 ^= d;
				c5 ^= d;
				d = (c2 ^ c6) & 0x0000FFFFFFFF0000L;
				c2 ^= d;
				c6 ^= d;
				d = (c3 ^ c7) & 0x000000FFFFFFFF00L;
				c3 ^= d;
				c7 ^= d;
				internalState[0] = c0;
				internalState[1] = c1;
				internalState[2] = c2;
				internalState[3] = c3;
				internalState[4] = c4;
				internalState[5] = c5;
				internalState[6] = c6;
				internalState[7] = c7;
				break;
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported block length: only 128/256/512 are allowed");
			}
		}
	}

	private static long MixColumn(long c) {
		//        // Calculate column multiplied by powers of 'x'
		//        long x0 = c;
		//        long x1 = mulX(x0);
		//        long x2 = mulX(x1);
		//        long x3 = mulX(x2);
		//
		//        // Calculate products with circulant matrix from (0x01, 0x01, 0x05, 0x01, 0x08, 0x06, 0x07, 0x04)
		//        long m0 = x0;
		//        long m1 = x0;
		//        long m2 = x0 ^ x2;
		//        long m3 = x0;
		//        long m4 = x3;
		//        long m5 = x1 ^ x2;
		//        long m6 = x0 ^ x1 ^ x2;
		//        long m7 = x2;
		//
		//        // Assemble the rotated products
		//        return m0
		//            ^ rotate(8, m1)
		//            ^ rotate(16, m2)
		//            ^ rotate(24, m3)
		//            ^ rotate(32, m4)
		//            ^ rotate(40, m5)
		//            ^ rotate(48, m6)
		//            ^ rotate(56, m7);
		long x1 = MulX(c);
		long u;
		long v;
		u = Rotate(8, c) ^ c;
		u ^= Rotate(16, u);
		u ^= Rotate(48, c);
		v = MulX2(u ^ c ^ x1);
		return u ^ Rotate(32, v) ^ Rotate(40, x1) ^ Rotate(48, x1);
	}

	private void MixColumns() {
		for (int col = 0; col < wordsInBlock; ++col) {
			internalState[col] = MixColumn(internalState[col]);
		}
	}

	private static long MixColumnInv(long c) {
		/*
		// Calculate column multiplied by powers of 'x'
		long x0 = c;
		long x1 = mulX(x0);
		long x2 = mulX(x1);
		long x3 = mulX(x2);
		long x4 = mulX(x3);
		long x5 = mulX(x4);
		long x6 = mulX(x5);
		long x7 = mulX(x6);

		// Calculate products with circulant matrix from (0xAD,0x95,0x76,0xA8,0x2F,0x49,0xD7,0xCA)
		//        long m0 = x0 ^ x2 ^ x3 ^ x5 ^ x7;
		//        long m1 = x0 ^ x2 ^ x4 ^ x7;
		//        long m2 = x1 ^ x2 ^ x4 ^ x5 ^ x6;
		//        long m3 = x3 ^ x5 ^ x7;
		//        long m4 = x0 ^ x1 ^ x2 ^ x3 ^ x5;
		//        long m5 = x0 ^ x3 ^ x6;
		//        long m6 = x0 ^ x1 ^ x2 ^ x4 ^ x6 ^ x7;
		//        long m7 = x1 ^ x3 ^ x6 ^ x7;

		long m5 = x0 ^ x3 ^ x6;
		x0 ^= x2;
		long m3 = x3 ^ x5 ^ x7;
		long m0 = m3 ^ x0;
		long m6 = x0 ^ x4;
		long m1 = m6 ^ x7;
		x5 ^= x1;
		x7 ^= x1 ^ x6;
		long m2 = x2 ^ x4 ^ x5 ^ x6;
		long m4 = x0 ^ x3 ^ x5;
		m6 ^= x7;
		long m7 = x3 ^ x7;

		// Assemble the rotated products
		return m0
		^ rotate(8, m1)
		^ rotate(16, m2)
		^ rotate(24, m3)
		^ rotate(32, m4)
		^ rotate(40, m5)
		^ rotate(48, m6)
		^ rotate(56, m7);
		 */
		long u0 = c;
		u0 ^= Rotate(8, u0);
		u0 ^= Rotate(32, u0);
		u0 ^= Rotate(48, c);
		long t = u0 ^ c;
		long c48 = Rotate(48, c);
		long c56 = Rotate(56, c);
		long u7 = t ^ c56;
		long u6 = Rotate(56, t);
		u6 ^= MulX(u7);
		long u5 = Rotate(16, t) ^ c;
		u5 ^= Rotate(40, MulX(u6) ^ c);
		long u4 = t ^ c48;
		u4 ^= MulX(u5);
		long u3 = Rotate(16, u0);
		u3 ^= MulX(u4);
		long u2 = t ^ Rotate(24, c) ^ c48 ^ c56;
		u2 ^= MulX(u3);
		long u1 = Rotate(32, t) ^ c ^ c56;
		u1 ^= MulX(u2);
		u0 ^= MulX(Rotate(40, u1));
		return u0;
	}

	private void MixColumnsInv() {
		for (int col = 0; col < wordsInBlock; ++col) {
			internalState[col] = MixColumnInv(internalState[col]);
		}
	}

	private static long MulX(long n) {
		return ((n & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((n & unchecked((long)0x8080808080808080UL)) >>> 7) * 0x1DL);
	}

	private static long MulX2(long n) {
		return ((n & 0x3F3F3F3F3F3F3F3FL) << 2) ^ (((n & unchecked((long)0x8080808080808080UL)) >>> 6) * 0x1DL) ^ (((n & 0x4040404040404040L) >>> 6) * 0x1DL);
	}

	//    private static long mulX4(long n)
	//    {
	//        long u = n & 0xF0F0F0F0F0F0F0F0L;
	//        return ((n & 0x0F0F0F0F0F0F0F0FL) << 4) ^ u ^ (u >>> 1) ^ (u >>> 2) ^ (u >>> 4);
	//    }
	/*
	 * Pair-wise modular multiplication of 8 byte-pairs.
	 *
	 * REDUCTION_POLYNOMIAL is x^8 + x^4 + x^3 + x^2 + 1
	 */
	//    private static long multiplyGFx8(long u, long v, int vMaxDegree)
	//    {
	//        long r = u & ((v & 0x0101010101010101L) * 0xFFL);
	//        for (int i = 1; i <= vMaxDegree; ++i)
	//        {
	//            u = ((u & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((u >>> 7) & 0x0101010101010101L) * 0x1DL);
	//            v >>>= 1;
	//
	//            r ^= u & ((v & 0x0101010101010101L) * 0xFFL);
	//        }
	//
	//        return r;
	//    }
	//    private static long multiplyMDS(long u)
	//    {
	//        long r = 0, s = 0, t = (u >>> 8);
	//        r ^= u & 0x0000001F00000000L; r <<= 1;
	//        s ^= t & 0x00000000E0000000L; s <<= 1;
	//        r ^= u & 0x3F3F3F00003F0000L; r <<= 1;
	//        s ^= t & 0x00C0C0C00000C000L; s <<= 1;
	//        r ^= u & 0x007F7F0000000000L; r <<= 1;
	//        s ^= t & 0x0000808000000000L; s <<= 1;
	//        r ^= u & 0x00FF0000FFFFFFFFL;
	//        r ^= s ^ (s << 2) ^ (s << 3) ^ (s << 4);
	//        return r;
	//    }
	private static long Rotate(int n, long x) {
		return (x >>> n) | (x << -n);
	}

	private void RotateLeft(long[] x, long[] z) {
		switch (wordsInBlock) {
		case 2:
			{
				long x0 = x[0];
				long x1 = x[1];
				z[0] = (x0 >>> 56) | (x1 << 8);
				z[1] = (x1 >>> 56) | (x0 << 8);
				break;
			}
		case 4:
			{
				long x0 = x[0];
				long x1 = x[1];
				long x2 = x[2];
				long x3 = x[3];
				z[0] = (x1 >>> 24) | (x2 << 40);
				z[1] = (x2 >>> 24) | (x3 << 40);
				z[2] = (x3 >>> 24) | (x0 << 40);
				z[3] = (x0 >>> 24) | (x1 << 40);
				break;
			}
		case 8:
			{
				long x0 = x[0];
				long x1 = x[1];
				long x2 = x[2];
				long x3 = x[3];
				long x4 = x[4];
				long x5 = x[5];
				long x6 = x[6];
				long x7 = x[7];
				z[0] = (x2 >>> 24) | (x3 << 40);
				z[1] = (x3 >>> 24) | (x4 << 40);
				z[2] = (x4 >>> 24) | (x5 << 40);
				z[3] = (x5 >>> 24) | (x6 << 40);
				z[4] = (x6 >>> 24) | (x7 << 40);
				z[5] = (x7 >>> 24) | (x0 << 40);
				z[6] = (x0 >>> 24) | (x1 << 40);
				z[7] = (x1 >>> 24) | (x2 << 40);
				break;
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported block length: only 128/256/512 are allowed");
			}
		}
	}

	//    private static final long mdsMatrix = 0x0407060801050101L;
	//    private static final long mdsInvMatrix = 0xCAD7492FA87695ADL;
	private static readonly byte[] S0 = new byte[] { unchecked((byte)(0xa8)), unchecked((byte)(0x43)), unchecked((byte)(0x5f)), unchecked((byte)(0x06)), unchecked((byte)(0x6b)), unchecked((byte)(0x75)), unchecked((byte)(0x6c)), unchecked((byte)(0x59)), unchecked((byte)(0x71)), unchecked((byte)(0xdf)), unchecked((byte)(0x87)), unchecked((byte)(0x95)), unchecked((byte)(0x17)), unchecked((byte)(0xf0)), unchecked((byte)(0xd8)), unchecked((byte)(0x09)), unchecked((byte)(0x6d)), unchecked((byte)(0xf3)), unchecked((byte)(0x1d)), unchecked((byte)(0xcb)), unchecked((byte)(0xc9)), unchecked((byte)(0x4d)), unchecked((byte)(0x2c)), unchecked((byte)(0xaf)), unchecked((byte)(0x79)), unchecked((byte)(0xe0)), unchecked((byte)(0x97)), unchecked((byte)(0xfd)), unchecked((byte)(0x6f)), unchecked((byte)(0x4b)), unchecked((byte)(0x45)), unchecked((byte)(0x39)), unchecked((byte)(0x3e)), unchecked((byte)(0xdd)), unchecked((byte)(0xa3)), unchecked((byte)(0x4f)), unchecked((byte)(0xb4)), unchecked((byte)(0xb6)), unchecked((byte)(0x9a)), unchecked((byte)(0x0e)), unchecked((byte)(0x1f)), unchecked((byte)(0xbf)), unchecked((byte)(0x15)), unchecked((byte)(0xe1)), unchecked((byte)(0x49)), unchecked((byte)(0xd2)), unchecked((byte)(0x93)), unchecked((byte)(0xc6)), unchecked((byte)(0x92)), unchecked((byte)(0x72)), unchecked((byte)(0x9e)), unchecked((byte)(0x61)), unchecked((byte)(0xd1)), unchecked((byte)(0x63)), unchecked((byte)(0xfa)), unchecked((byte)(0xee)), unchecked((byte)(0xf4)), unchecked((byte)(0x19)), unchecked((byte)(0xd5)), unchecked((byte)(0xad)), unchecked((byte)(0x58)), unchecked((byte)(0xa4)), unchecked((byte)(0xbb)), unchecked((byte)(0xa1)), unchecked((byte)(0xdc)), unchecked((byte)(0xf2)), unchecked((byte)(0x83)), unchecked((byte)(0x37)), unchecked((byte)(0x42)), unchecked((byte)(0xe4)), unchecked((byte)(0x7a)), unchecked((byte)(0x32)), unchecked((byte)(0x9c)), unchecked((byte)(0xcc)), unchecked((byte)(0xab)), unchecked((byte)(0x4a)), unchecked((byte)(0x8f)), unchecked((byte)(0x6e)), unchecked((byte)(0x04)), unchecked((byte)(0x27)), unchecked((byte)(0x2e)), unchecked((byte)(0xe7)), unchecked((byte)(0xe2)), unchecked((byte)(0x5a)), unchecked((byte)(0x96)), unchecked((byte)(0x16)), unchecked((byte)(0x23)), unchecked((byte)(0x2b)), unchecked((byte)(0xc2)), unchecked((byte)(0x65)), unchecked((byte)(0x66)), unchecked((byte)(0x0f)), unchecked((byte)(0xbc)), unchecked((byte)(0xa9)), unchecked((byte)(0x47)), unchecked((byte)(0x41)), unchecked((byte)(0x34)), unchecked((byte)(0x48)), unchecked((byte)(0xfc)), unchecked((byte)(0xb7)), unchecked((byte)(0x6a)), unchecked((byte)(0x88)), unchecked((byte)(0xa5)), unchecked((byte)(0x53)), unchecked((byte)(0x86)), unchecked((byte)(0xf9)), unchecked((byte)(0x5b)), unchecked((byte)(0xdb)), unchecked((byte)(0x38)), unchecked((byte)(0x7b)), unchecked((byte)(0xc3)), unchecked((byte)(0x1e)), unchecked((byte)(0x22)), unchecked((byte)(0x33)), unchecked((byte)(0x24)), unchecked((byte)(0x28)), unchecked((byte)(0x36)), unchecked((byte)(0xc7)), unchecked((byte)(0xb2)), unchecked((byte)(0x3b)), unchecked((byte)(0x8e)), unchecked((byte)(0x77)), unchecked((byte)(0xba)), unchecked((byte)(0xf5)), unchecked((byte)(0x14)), unchecked((byte)(0x9f)), unchecked((byte)(0x08)), unchecked((byte)(0x55)), unchecked((byte)(0x9b)), unchecked((byte)(0x4c)), unchecked((byte)(0xfe)), unchecked((byte)(0x60)), unchecked((byte)(0x5c)), unchecked((byte)(0xda)), unchecked((byte)(0x18)), unchecked((byte)(0x46)), unchecked((byte)(0xcd)), unchecked((byte)(0x7d)), unchecked((byte)(0x21)), unchecked((byte)(0xb0)), unchecked((byte)(0x3f)), unchecked((byte)(0x1b)), unchecked((byte)(0x89)), unchecked((byte)(0xff)), unchecked((byte)(0xeb)), unchecked((byte)(0x84)), unchecked((byte)(0x69)), unchecked((byte)(0x3a)), unchecked((byte)(0x9d)), unchecked((byte)(0xd7)), unchecked((byte)(0xd3)), unchecked((byte)(0x70)), unchecked((byte)(0x67)), unchecked((byte)(0x40)), unchecked((byte)(0xb5)), unchecked((byte)(0xde)), unchecked((byte)(0x5d)), unchecked((byte)(0x30)), unchecked((byte)(0x91)), unchecked((byte)(0xb1)), unchecked((byte)(0x78)), unchecked((byte)(0x11)), unchecked((byte)(0x01)), unchecked((byte)(0xe5)), unchecked((byte)(0x00)), unchecked((byte)(0x68)), unchecked((byte)(0x98)), unchecked((byte)(0xa0)), unchecked((byte)(0xc5)), unchecked((byte)(0x02)), unchecked((byte)(0xa6)), unchecked((byte)(0x74)), unchecked((byte)(0x2d)), unchecked((byte)(0x0b)), unchecked((byte)(0xa2)), unchecked((byte)(0x76)), unchecked((byte)(0xb3)), unchecked((byte)(0xbe)), unchecked((byte)(0xce)), unchecked((byte)(0xbd)), unchecked((byte)(0xae)), unchecked((byte)(0xe9)), unchecked((byte)(0x8a)), unchecked((byte)(0x31)), unchecked((byte)(0x1c)), unchecked((byte)(0xec)), unchecked((byte)(0xf1)), unchecked((byte)(0x99)), unchecked((byte)(0x94)), unchecked((byte)(0xaa)), unchecked((byte)(0xf6)), unchecked((byte)(0x26)), unchecked((byte)(0x2f)), unchecked((byte)(0xef)), unchecked((byte)(0xe8)), unchecked((byte)(0x8c)), unchecked((byte)(0x35)), unchecked((byte)(0x03)), unchecked((byte)(0xd4)), unchecked((byte)(0x7f)), unchecked((byte)(0xfb)), unchecked((byte)(0x05)), unchecked((byte)(0xc1)), unchecked((byte)(0x5e)), unchecked((byte)(0x90)), unchecked((byte)(0x20)), unchecked((byte)(0x3d)), unchecked((byte)(0x82)), unchecked((byte)(0xf7)), unchecked((byte)(0xea)), unchecked((byte)(0x0a)), unchecked((byte)(0x0d)), unchecked((byte)(0x7e)), unchecked((byte)(0xf8)), unchecked((byte)(0x50)), unchecked((byte)(0x1a)), unchecked((byte)(0xc4)), unchecked((byte)(0x07)), unchecked((byte)(0x57)), unchecked((byte)(0xb8)), unchecked((byte)(0x3c)), unchecked((byte)(0x62)), unchecked((byte)(0xe3)), unchecked((byte)(0xc8)), unchecked((byte)(0xac)), unchecked((byte)(0x52)), unchecked((byte)(0x64)), unchecked((byte)(0x10)), unchecked((byte)(0xd0)), unchecked((byte)(0xd9)), unchecked((byte)(0x13)), unchecked((byte)(0x0c)), unchecked((byte)(0x12)), unchecked((byte)(0x29)), unchecked((byte)(0x51)), unchecked((byte)(0xb9)), unchecked((byte)(0xcf)), unchecked((byte)(0xd6)), unchecked((byte)(0x73)), unchecked((byte)(0x8d)), unchecked((byte)(0x81)), unchecked((byte)(0x54)), unchecked((byte)(0xc0)), unchecked((byte)(0xed)), unchecked((byte)(0x4e)), unchecked((byte)(0x44)), unchecked((byte)(0xa7)), unchecked((byte)(0x2a)), unchecked((byte)(0x85)), unchecked((byte)(0x25)), unchecked((byte)(0xe6)), unchecked((byte)(0xca)), unchecked((byte)(0x7c)), unchecked((byte)(0x8b)), unchecked((byte)(0x56)), unchecked((byte)(0x80)) };

	private static readonly byte[] S1 = new byte[] { unchecked((byte)(0xce)), unchecked((byte)(0xbb)), unchecked((byte)(0xeb)), unchecked((byte)(0x92)), unchecked((byte)(0xea)), unchecked((byte)(0xcb)), unchecked((byte)(0x13)), unchecked((byte)(0xc1)), unchecked((byte)(0xe9)), unchecked((byte)(0x3a)), unchecked((byte)(0xd6)), unchecked((byte)(0xb2)), unchecked((byte)(0xd2)), unchecked((byte)(0x90)), unchecked((byte)(0x17)), unchecked((byte)(0xf8)), unchecked((byte)(0x42)), unchecked((byte)(0x15)), unchecked((byte)(0x56)), unchecked((byte)(0xb4)), unchecked((byte)(0x65)), unchecked((byte)(0x1c)), unchecked((byte)(0x88)), unchecked((byte)(0x43)), unchecked((byte)(0xc5)), unchecked((byte)(0x5c)), unchecked((byte)(0x36)), unchecked((byte)(0xba)), unchecked((byte)(0xf5)), unchecked((byte)(0x57)), unchecked((byte)(0x67)), unchecked((byte)(0x8d)), unchecked((byte)(0x31)), unchecked((byte)(0xf6)), unchecked((byte)(0x64)), unchecked((byte)(0x58)), unchecked((byte)(0x9e)), unchecked((byte)(0xf4)), unchecked((byte)(0x22)), unchecked((byte)(0xaa)), unchecked((byte)(0x75)), unchecked((byte)(0x0f)), unchecked((byte)(0x02)), unchecked((byte)(0xb1)), unchecked((byte)(0xdf)), unchecked((byte)(0x6d)), unchecked((byte)(0x73)), unchecked((byte)(0x4d)), unchecked((byte)(0x7c)), unchecked((byte)(0x26)), unchecked((byte)(0x2e)), unchecked((byte)(0xf7)), unchecked((byte)(0x08)), unchecked((byte)(0x5d)), unchecked((byte)(0x44)), unchecked((byte)(0x3e)), unchecked((byte)(0x9f)), unchecked((byte)(0x14)), unchecked((byte)(0xc8)), unchecked((byte)(0xae)), unchecked((byte)(0x54)), unchecked((byte)(0x10)), unchecked((byte)(0xd8)), unchecked((byte)(0xbc)), unchecked((byte)(0x1a)), unchecked((byte)(0x6b)), unchecked((byte)(0x69)), unchecked((byte)(0xf3)), unchecked((byte)(0xbd)), unchecked((byte)(0x33)), unchecked((byte)(0xab)), unchecked((byte)(0xfa)), unchecked((byte)(0xd1)), unchecked((byte)(0x9b)), unchecked((byte)(0x68)), unchecked((byte)(0x4e)), unchecked((byte)(0x16)), unchecked((byte)(0x95)), unchecked((byte)(0x91)), unchecked((byte)(0xee)), unchecked((byte)(0x4c)), unchecked((byte)(0x63)), unchecked((byte)(0x8e)), unchecked((byte)(0x5b)), unchecked((byte)(0xcc)), unchecked((byte)(0x3c)), unchecked((byte)(0x19)), unchecked((byte)(0xa1)), unchecked((byte)(0x81)), unchecked((byte)(0x49)), unchecked((byte)(0x7b)), unchecked((byte)(0xd9)), unchecked((byte)(0x6f)), unchecked((byte)(0x37)), unchecked((byte)(0x60)), unchecked((byte)(0xca)), unchecked((byte)(0xe7)), unchecked((byte)(0x2b)), unchecked((byte)(0x48)), unchecked((byte)(0xfd)), unchecked((byte)(0x96)), unchecked((byte)(0x45)), unchecked((byte)(0xfc)), unchecked((byte)(0x41)), unchecked((byte)(0x12)), unchecked((byte)(0x0d)), unchecked((byte)(0x79)), unchecked((byte)(0xe5)), unchecked((byte)(0x89)), unchecked((byte)(0x8c)), unchecked((byte)(0xe3)), unchecked((byte)(0x20)), unchecked((byte)(0x30)), unchecked((byte)(0xdc)), unchecked((byte)(0xb7)), unchecked((byte)(0x6c)), unchecked((byte)(0x4a)), unchecked((byte)(0xb5)), unchecked((byte)(0x3f)), unchecked((byte)(0x97)), unchecked((byte)(0xd4)), unchecked((byte)(0x62)), unchecked((byte)(0x2d)), unchecked((byte)(0x06)), unchecked((byte)(0xa4)), unchecked((byte)(0xa5)), unchecked((byte)(0x83)), unchecked((byte)(0x5f)), unchecked((byte)(0x2a)), unchecked((byte)(0xda)), unchecked((byte)(0xc9)), unchecked((byte)(0x00)), unchecked((byte)(0x7e)), unchecked((byte)(0xa2)), unchecked((byte)(0x55)), unchecked((byte)(0xbf)), unchecked((byte)(0x11)), unchecked((byte)(0xd5)), unchecked((byte)(0x9c)), unchecked((byte)(0xcf)), unchecked((byte)(0x0e)), unchecked((byte)(0x0a)), unchecked((byte)(0x3d)), unchecked((byte)(0x51)), unchecked((byte)(0x7d)), unchecked((byte)(0x93)), unchecked((byte)(0x1b)), unchecked((byte)(0xfe)), unchecked((byte)(0xc4)), unchecked((byte)(0x47)), unchecked((byte)(0x09)), unchecked((byte)(0x86)), unchecked((byte)(0x0b)), unchecked((byte)(0x8f)), unchecked((byte)(0x9d)), unchecked((byte)(0x6a)), unchecked((byte)(0x07)), unchecked((byte)(0xb9)), unchecked((byte)(0xb0)), unchecked((byte)(0x98)), unchecked((byte)(0x18)), unchecked((byte)(0x32)), unchecked((byte)(0x71)), unchecked((byte)(0x4b)), unchecked((byte)(0xef)), unchecked((byte)(0x3b)), unchecked((byte)(0x70)), unchecked((byte)(0xa0)), unchecked((byte)(0xe4)), unchecked((byte)(0x40)), unchecked((byte)(0xff)), unchecked((byte)(0xc3)), unchecked((byte)(0xa9)), unchecked((byte)(0xe6)), unchecked((byte)(0x78)), unchecked((byte)(0xf9)), unchecked((byte)(0x8b)), unchecked((byte)(0x46)), unchecked((byte)(0x80)), unchecked((byte)(0x1e)), unchecked((byte)(0x38)), unchecked((byte)(0xe1)), unchecked((byte)(0xb8)), unchecked((byte)(0xa8)), unchecked((byte)(0xe0)), unchecked((byte)(0x0c)), unchecked((byte)(0x23)), unchecked((byte)(0x76)), unchecked((byte)(0x1d)), unchecked((byte)(0x25)), unchecked((byte)(0x24)), unchecked((byte)(0x05)), unchecked((byte)(0xf1)), unchecked((byte)(0x6e)), unchecked((byte)(0x94)), unchecked((byte)(0x28)), unchecked((byte)(0x9a)), unchecked((byte)(0x84)), unchecked((byte)(0xe8)), unchecked((byte)(0xa3)), unchecked((byte)(0x4f)), unchecked((byte)(0x77)), unchecked((byte)(0xd3)), unchecked((byte)(0x85)), unchecked((byte)(0xe2)), unchecked((byte)(0x52)), unchecked((byte)(0xf2)), unchecked((byte)(0x82)), unchecked((byte)(0x50)), unchecked((byte)(0x7a)), unchecked((byte)(0x2f)), unchecked((byte)(0x74)), unchecked((byte)(0x53)), unchecked((byte)(0xb3)), unchecked((byte)(0x61)), unchecked((byte)(0xaf)), unchecked((byte)(0x39)), unchecked((byte)(0x35)), unchecked((byte)(0xde)), unchecked((byte)(0xcd)), unchecked((byte)(0x1f)), unchecked((byte)(0x99)), unchecked((byte)(0xac)), unchecked((byte)(0xad)), unchecked((byte)(0x72)), unchecked((byte)(0x2c)), unchecked((byte)(0xdd)), unchecked((byte)(0xd0)), unchecked((byte)(0x87)), unchecked((byte)(0xbe)), unchecked((byte)(0x5e)), unchecked((byte)(0xa6)), unchecked((byte)(0xec)), unchecked((byte)(0x04)), unchecked((byte)(0xc6)), unchecked((byte)(0x03)), unchecked((byte)(0x34)), unchecked((byte)(0xfb)), unchecked((byte)(0xdb)), unchecked((byte)(0x59)), unchecked((byte)(0xb6)), unchecked((byte)(0xc2)), unchecked((byte)(0x01)), unchecked((byte)(0xf0)), unchecked((byte)(0x5a)), unchecked((byte)(0xed)), unchecked((byte)(0xa7)), unchecked((byte)(0x66)), unchecked((byte)(0x21)), unchecked((byte)(0x7f)), unchecked((byte)(0x8a)), unchecked((byte)(0x27)), unchecked((byte)(0xc7)), unchecked((byte)(0xc0)), unchecked((byte)(0x29)), unchecked((byte)(0xd7)) };

	private static readonly byte[] S2 = new byte[] { unchecked((byte)(0x93)), unchecked((byte)(0xd9)), unchecked((byte)(0x9a)), unchecked((byte)(0xb5)), unchecked((byte)(0x98)), unchecked((byte)(0x22)), unchecked((byte)(0x45)), unchecked((byte)(0xfc)), unchecked((byte)(0xba)), unchecked((byte)(0x6a)), unchecked((byte)(0xdf)), unchecked((byte)(0x02)), unchecked((byte)(0x9f)), unchecked((byte)(0xdc)), unchecked((byte)(0x51)), unchecked((byte)(0x59)), unchecked((byte)(0x4a)), unchecked((byte)(0x17)), unchecked((byte)(0x2b)), unchecked((byte)(0xc2)), unchecked((byte)(0x94)), unchecked((byte)(0xf4)), unchecked((byte)(0xbb)), unchecked((byte)(0xa3)), unchecked((byte)(0x62)), unchecked((byte)(0xe4)), unchecked((byte)(0x71)), unchecked((byte)(0xd4)), unchecked((byte)(0xcd)), unchecked((byte)(0x70)), unchecked((byte)(0x16)), unchecked((byte)(0xe1)), unchecked((byte)(0x49)), unchecked((byte)(0x3c)), unchecked((byte)(0xc0)), unchecked((byte)(0xd8)), unchecked((byte)(0x5c)), unchecked((byte)(0x9b)), unchecked((byte)(0xad)), unchecked((byte)(0x85)), unchecked((byte)(0x53)), unchecked((byte)(0xa1)), unchecked((byte)(0x7a)), unchecked((byte)(0xc8)), unchecked((byte)(0x2d)), unchecked((byte)(0xe0)), unchecked((byte)(0xd1)), unchecked((byte)(0x72)), unchecked((byte)(0xa6)), unchecked((byte)(0x2c)), unchecked((byte)(0xc4)), unchecked((byte)(0xe3)), unchecked((byte)(0x76)), unchecked((byte)(0x78)), unchecked((byte)(0xb7)), unchecked((byte)(0xb4)), unchecked((byte)(0x09)), unchecked((byte)(0x3b)), unchecked((byte)(0x0e)), unchecked((byte)(0x41)), unchecked((byte)(0x4c)), unchecked((byte)(0xde)), unchecked((byte)(0xb2)), unchecked((byte)(0x90)), unchecked((byte)(0x25)), unchecked((byte)(0xa5)), unchecked((byte)(0xd7)), unchecked((byte)(0x03)), unchecked((byte)(0x11)), unchecked((byte)(0x00)), unchecked((byte)(0xc3)), unchecked((byte)(0x2e)), unchecked((byte)(0x92)), unchecked((byte)(0xef)), unchecked((byte)(0x4e)), unchecked((byte)(0x12)), unchecked((byte)(0x9d)), unchecked((byte)(0x7d)), unchecked((byte)(0xcb)), unchecked((byte)(0x35)), unchecked((byte)(0x10)), unchecked((byte)(0xd5)), unchecked((byte)(0x4f)), unchecked((byte)(0x9e)), unchecked((byte)(0x4d)), unchecked((byte)(0xa9)), unchecked((byte)(0x55)), unchecked((byte)(0xc6)), unchecked((byte)(0xd0)), unchecked((byte)(0x7b)), unchecked((byte)(0x18)), unchecked((byte)(0x97)), unchecked((byte)(0xd3)), unchecked((byte)(0x36)), unchecked((byte)(0xe6)), unchecked((byte)(0x48)), unchecked((byte)(0x56)), unchecked((byte)(0x81)), unchecked((byte)(0x8f)), unchecked((byte)(0x77)), unchecked((byte)(0xcc)), unchecked((byte)(0x9c)), unchecked((byte)(0xb9)), unchecked((byte)(0xe2)), unchecked((byte)(0xac)), unchecked((byte)(0xb8)), unchecked((byte)(0x2f)), unchecked((byte)(0x15)), unchecked((byte)(0xa4)), unchecked((byte)(0x7c)), unchecked((byte)(0xda)), unchecked((byte)(0x38)), unchecked((byte)(0x1e)), unchecked((byte)(0x0b)), unchecked((byte)(0x05)), unchecked((byte)(0xd6)), unchecked((byte)(0x14)), unchecked((byte)(0x6e)), unchecked((byte)(0x6c)), unchecked((byte)(0x7e)), unchecked((byte)(0x66)), unchecked((byte)(0xfd)), unchecked((byte)(0xb1)), unchecked((byte)(0xe5)), unchecked((byte)(0x60)), unchecked((byte)(0xaf)), unchecked((byte)(0x5e)), unchecked((byte)(0x33)), unchecked((byte)(0x87)), unchecked((byte)(0xc9)), unchecked((byte)(0xf0)), unchecked((byte)(0x5d)), unchecked((byte)(0x6d)), unchecked((byte)(0x3f)), unchecked((byte)(0x88)), unchecked((byte)(0x8d)), unchecked((byte)(0xc7)), unchecked((byte)(0xf7)), unchecked((byte)(0x1d)), unchecked((byte)(0xe9)), unchecked((byte)(0xec)), unchecked((byte)(0xed)), unchecked((byte)(0x80)), unchecked((byte)(0x29)), unchecked((byte)(0x27)), unchecked((byte)(0xcf)), unchecked((byte)(0x99)), unchecked((byte)(0xa8)), unchecked((byte)(0x50)), unchecked((byte)(0x0f)), unchecked((byte)(0x37)), unchecked((byte)(0x24)), unchecked((byte)(0x28)), unchecked((byte)(0x30)), unchecked((byte)(0x95)), unchecked((byte)(0xd2)), unchecked((byte)(0x3e)), unchecked((byte)(0x5b)), unchecked((byte)(0x40)), unchecked((byte)(0x83)), unchecked((byte)(0xb3)), unchecked((byte)(0x69)), unchecked((byte)(0x57)), unchecked((byte)(0x1f)), unchecked((byte)(0x07)), unchecked((byte)(0x1c)), unchecked((byte)(0x8a)), unchecked((byte)(0xbc)), unchecked((byte)(0x20)), unchecked((byte)(0xeb)), unchecked((byte)(0xce)), unchecked((byte)(0x8e)), unchecked((byte)(0xab)), unchecked((byte)(0xee)), unchecked((byte)(0x31)), unchecked((byte)(0xa2)), unchecked((byte)(0x73)), unchecked((byte)(0xf9)), unchecked((byte)(0xca)), unchecked((byte)(0x3a)), unchecked((byte)(0x1a)), unchecked((byte)(0xfb)), unchecked((byte)(0x0d)), unchecked((byte)(0xc1)), unchecked((byte)(0xfe)), unchecked((byte)(0xfa)), unchecked((byte)(0xf2)), unchecked((byte)(0x6f)), unchecked((byte)(0xbd)), unchecked((byte)(0x96)), unchecked((byte)(0xdd)), unchecked((byte)(0x43)), unchecked((byte)(0x52)), unchecked((byte)(0xb6)), unchecked((byte)(0x08)), unchecked((byte)(0xf3)), unchecked((byte)(0xae)), unchecked((byte)(0xbe)), unchecked((byte)(0x19)), unchecked((byte)(0x89)), unchecked((byte)(0x32)), unchecked((byte)(0x26)), unchecked((byte)(0xb0)), unchecked((byte)(0xea)), unchecked((byte)(0x4b)), unchecked((byte)(0x64)), unchecked((byte)(0x84)), unchecked((byte)(0x82)), unchecked((byte)(0x6b)), unchecked((byte)(0xf5)), unchecked((byte)(0x79)), unchecked((byte)(0xbf)), unchecked((byte)(0x01)), unchecked((byte)(0x5f)), unchecked((byte)(0x75)), unchecked((byte)(0x63)), unchecked((byte)(0x1b)), unchecked((byte)(0x23)), unchecked((byte)(0x3d)), unchecked((byte)(0x68)), unchecked((byte)(0x2a)), unchecked((byte)(0x65)), unchecked((byte)(0xe8)), unchecked((byte)(0x91)), unchecked((byte)(0xf6)), unchecked((byte)(0xff)), unchecked((byte)(0x13)), unchecked((byte)(0x58)), unchecked((byte)(0xf1)), unchecked((byte)(0x47)), unchecked((byte)(0x0a)), unchecked((byte)(0x7f)), unchecked((byte)(0xc5)), unchecked((byte)(0xa7)), unchecked((byte)(0xe7)), unchecked((byte)(0x61)), unchecked((byte)(0x5a)), unchecked((byte)(0x06)), unchecked((byte)(0x46)), unchecked((byte)(0x44)), unchecked((byte)(0x42)), unchecked((byte)(0x04)), unchecked((byte)(0xa0)), unchecked((byte)(0xdb)), unchecked((byte)(0x39)), unchecked((byte)(0x86)), unchecked((byte)(0x54)), unchecked((byte)(0xaa)), unchecked((byte)(0x8c)), unchecked((byte)(0x34)), unchecked((byte)(0x21)), unchecked((byte)(0x8b)), unchecked((byte)(0xf8)), unchecked((byte)(0x0c)), unchecked((byte)(0x74)), unchecked((byte)(0x67)) };

	private static readonly byte[] S3 = new byte[] { unchecked((byte)(0x68)), unchecked((byte)(0x8d)), unchecked((byte)(0xca)), unchecked((byte)(0x4d)), unchecked((byte)(0x73)), unchecked((byte)(0x4b)), unchecked((byte)(0x4e)), unchecked((byte)(0x2a)), unchecked((byte)(0xd4)), unchecked((byte)(0x52)), unchecked((byte)(0x26)), unchecked((byte)(0xb3)), unchecked((byte)(0x54)), unchecked((byte)(0x1e)), unchecked((byte)(0x19)), unchecked((byte)(0x1f)), unchecked((byte)(0x22)), unchecked((byte)(0x03)), unchecked((byte)(0x46)), unchecked((byte)(0x3d)), unchecked((byte)(0x2d)), unchecked((byte)(0x4a)), unchecked((byte)(0x53)), unchecked((byte)(0x83)), unchecked((byte)(0x13)), unchecked((byte)(0x8a)), unchecked((byte)(0xb7)), unchecked((byte)(0xd5)), unchecked((byte)(0x25)), unchecked((byte)(0x79)), unchecked((byte)(0xf5)), unchecked((byte)(0xbd)), unchecked((byte)(0x58)), unchecked((byte)(0x2f)), unchecked((byte)(0x0d)), unchecked((byte)(0x02)), unchecked((byte)(0xed)), unchecked((byte)(0x51)), unchecked((byte)(0x9e)), unchecked((byte)(0x11)), unchecked((byte)(0xf2)), unchecked((byte)(0x3e)), unchecked((byte)(0x55)), unchecked((byte)(0x5e)), unchecked((byte)(0xd1)), unchecked((byte)(0x16)), unchecked((byte)(0x3c)), unchecked((byte)(0x66)), unchecked((byte)(0x70)), unchecked((byte)(0x5d)), unchecked((byte)(0xf3)), unchecked((byte)(0x45)), unchecked((byte)(0x40)), unchecked((byte)(0xcc)), unchecked((byte)(0xe8)), unchecked((byte)(0x94)), unchecked((byte)(0x56)), unchecked((byte)(0x08)), unchecked((byte)(0xce)), unchecked((byte)(0x1a)), unchecked((byte)(0x3a)), unchecked((byte)(0xd2)), unchecked((byte)(0xe1)), unchecked((byte)(0xdf)), unchecked((byte)(0xb5)), unchecked((byte)(0x38)), unchecked((byte)(0x6e)), unchecked((byte)(0x0e)), unchecked((byte)(0xe5)), unchecked((byte)(0xf4)), unchecked((byte)(0xf9)), unchecked((byte)(0x86)), unchecked((byte)(0xe9)), unchecked((byte)(0x4f)), unchecked((byte)(0xd6)), unchecked((byte)(0x85)), unchecked((byte)(0x23)), unchecked((byte)(0xcf)), unchecked((byte)(0x32)), unchecked((byte)(0x99)), unchecked((byte)(0x31)), unchecked((byte)(0x14)), unchecked((byte)(0xae)), unchecked((byte)(0xee)), unchecked((byte)(0xc8)), unchecked((byte)(0x48)), unchecked((byte)(0xd3)), unchecked((byte)(0x30)), unchecked((byte)(0xa1)), unchecked((byte)(0x92)), unchecked((byte)(0x41)), unchecked((byte)(0xb1)), unchecked((byte)(0x18)), unchecked((byte)(0xc4)), unchecked((byte)(0x2c)), unchecked((byte)(0x71)), unchecked((byte)(0x72)), unchecked((byte)(0x44)), unchecked((byte)(0x15)), unchecked((byte)(0xfd)), unchecked((byte)(0x37)), unchecked((byte)(0xbe)), unchecked((byte)(0x5f)), unchecked((byte)(0xaa)), unchecked((byte)(0x9b)), unchecked((byte)(0x88)), unchecked((byte)(0xd8)), unchecked((byte)(0xab)), unchecked((byte)(0x89)), unchecked((byte)(0x9c)), unchecked((byte)(0xfa)), unchecked((byte)(0x60)), unchecked((byte)(0xea)), unchecked((byte)(0xbc)), unchecked((byte)(0x62)), unchecked((byte)(0x0c)), unchecked((byte)(0x24)), unchecked((byte)(0xa6)), unchecked((byte)(0xa8)), unchecked((byte)(0xec)), unchecked((byte)(0x67)), unchecked((byte)(0x20)), unchecked((byte)(0xdb)), unchecked((byte)(0x7c)), unchecked((byte)(0x28)), unchecked((byte)(0xdd)), unchecked((byte)(0xac)), unchecked((byte)(0x5b)), unchecked((byte)(0x34)), unchecked((byte)(0x7e)), unchecked((byte)(0x10)), unchecked((byte)(0xf1)), unchecked((byte)(0x7b)), unchecked((byte)(0x8f)), unchecked((byte)(0x63)), unchecked((byte)(0xa0)), unchecked((byte)(0x05)), unchecked((byte)(0x9a)), unchecked((byte)(0x43)), unchecked((byte)(0x77)), unchecked((byte)(0x21)), unchecked((byte)(0xbf)), unchecked((byte)(0x27)), unchecked((byte)(0x09)), unchecked((byte)(0xc3)), unchecked((byte)(0x9f)), unchecked((byte)(0xb6)), unchecked((byte)(0xd7)), unchecked((byte)(0x29)), unchecked((byte)(0xc2)), unchecked((byte)(0xeb)), unchecked((byte)(0xc0)), unchecked((byte)(0xa4)), unchecked((byte)(0x8b)), unchecked((byte)(0x8c)), unchecked((byte)(0x1d)), unchecked((byte)(0xfb)), unchecked((byte)(0xff)), unchecked((byte)(0xc1)), unchecked((byte)(0xb2)), unchecked((byte)(0x97)), unchecked((byte)(0x2e)), unchecked((byte)(0xf8)), unchecked((byte)(0x65)), unchecked((byte)(0xf6)), unchecked((byte)(0x75)), unchecked((byte)(0x07)), unchecked((byte)(0x04)), unchecked((byte)(0x49)), unchecked((byte)(0x33)), unchecked((byte)(0xe4)), unchecked((byte)(0xd9)), unchecked((byte)(0xb9)), unchecked((byte)(0xd0)), unchecked((byte)(0x42)), unchecked((byte)(0xc7)), unchecked((byte)(0x6c)), unchecked((byte)(0x90)), unchecked((byte)(0x00)), unchecked((byte)(0x8e)), unchecked((byte)(0x6f)), unchecked((byte)(0x50)), unchecked((byte)(0x01)), unchecked((byte)(0xc5)), unchecked((byte)(0xda)), unchecked((byte)(0x47)), unchecked((byte)(0x3f)), unchecked((byte)(0xcd)), unchecked((byte)(0x69)), unchecked((byte)(0xa2)), unchecked((byte)(0xe2)), unchecked((byte)(0x7a)), unchecked((byte)(0xa7)), unchecked((byte)(0xc6)), unchecked((byte)(0x93)), unchecked((byte)(0x0f)), unchecked((byte)(0x0a)), unchecked((byte)(0x06)), unchecked((byte)(0xe6)), unchecked((byte)(0x2b)), unchecked((byte)(0x96)), unchecked((byte)(0xa3)), unchecked((byte)(0x1c)), unchecked((byte)(0xaf)), unchecked((byte)(0x6a)), unchecked((byte)(0x12)), unchecked((byte)(0x84)), unchecked((byte)(0x39)), unchecked((byte)(0xe7)), unchecked((byte)(0xb0)), unchecked((byte)(0x82)), unchecked((byte)(0xf7)), unchecked((byte)(0xfe)), unchecked((byte)(0x9d)), unchecked((byte)(0x87)), unchecked((byte)(0x5c)), unchecked((byte)(0x81)), unchecked((byte)(0x35)), unchecked((byte)(0xde)), unchecked((byte)(0xb4)), unchecked((byte)(0xa5)), unchecked((byte)(0xfc)), unchecked((byte)(0x80)), unchecked((byte)(0xef)), unchecked((byte)(0xcb)), unchecked((byte)(0xbb)), unchecked((byte)(0x6b)), unchecked((byte)(0x76)), unchecked((byte)(0xba)), unchecked((byte)(0x5a)), unchecked((byte)(0x7d)), unchecked((byte)(0x78)), unchecked((byte)(0x0b)), unchecked((byte)(0x95)), unchecked((byte)(0xe3)), unchecked((byte)(0xad)), unchecked((byte)(0x74)), unchecked((byte)(0x98)), unchecked((byte)(0x3b)), unchecked((byte)(0x36)), unchecked((byte)(0x64)), unchecked((byte)(0x6d)), unchecked((byte)(0xdc)), unchecked((byte)(0xf0)), unchecked((byte)(0x59)), unchecked((byte)(0xa9)), unchecked((byte)(0x4c)), unchecked((byte)(0x17)), unchecked((byte)(0x7f)), unchecked((byte)(0x91)), unchecked((byte)(0xb8)), unchecked((byte)(0xc9)), unchecked((byte)(0x57)), unchecked((byte)(0x1b)), unchecked((byte)(0xe0)), unchecked((byte)(0x61)) };

	private static readonly byte[] T0 = new byte[] { unchecked((byte)(0xa4)), unchecked((byte)(0xa2)), unchecked((byte)(0xa9)), unchecked((byte)(0xc5)), unchecked((byte)(0x4e)), unchecked((byte)(0xc9)), unchecked((byte)(0x03)), unchecked((byte)(0xd9)), unchecked((byte)(0x7e)), unchecked((byte)(0x0f)), unchecked((byte)(0xd2)), unchecked((byte)(0xad)), unchecked((byte)(0xe7)), unchecked((byte)(0xd3)), unchecked((byte)(0x27)), unchecked((byte)(0x5b)), unchecked((byte)(0xe3)), unchecked((byte)(0xa1)), unchecked((byte)(0xe8)), unchecked((byte)(0xe6)), unchecked((byte)(0x7c)), unchecked((byte)(0x2a)), unchecked((byte)(0x55)), unchecked((byte)(0x0c)), unchecked((byte)(0x86)), unchecked((byte)(0x39)), unchecked((byte)(0xd7)), unchecked((byte)(0x8d)), unchecked((byte)(0xb8)), unchecked((byte)(0x12)), unchecked((byte)(0x6f)), unchecked((byte)(0x28)), unchecked((byte)(0xcd)), unchecked((byte)(0x8a)), unchecked((byte)(0x70)), unchecked((byte)(0x56)), unchecked((byte)(0x72)), unchecked((byte)(0xf9)), unchecked((byte)(0xbf)), unchecked((byte)(0x4f)), unchecked((byte)(0x73)), unchecked((byte)(0xe9)), unchecked((byte)(0xf7)), unchecked((byte)(0x57)), unchecked((byte)(0x16)), unchecked((byte)(0xac)), unchecked((byte)(0x50)), unchecked((byte)(0xc0)), unchecked((byte)(0x9d)), unchecked((byte)(0xb7)), unchecked((byte)(0x47)), unchecked((byte)(0x71)), unchecked((byte)(0x60)), unchecked((byte)(0xc4)), unchecked((byte)(0x74)), unchecked((byte)(0x43)), unchecked((byte)(0x6c)), unchecked((byte)(0x1f)), unchecked((byte)(0x93)), unchecked((byte)(0x77)), unchecked((byte)(0xdc)), unchecked((byte)(0xce)), unchecked((byte)(0x20)), unchecked((byte)(0x8c)), unchecked((byte)(0x99)), unchecked((byte)(0x5f)), unchecked((byte)(0x44)), unchecked((byte)(0x01)), unchecked((byte)(0xf5)), unchecked((byte)(0x1e)), unchecked((byte)(0x87)), unchecked((byte)(0x5e)), unchecked((byte)(0x61)), unchecked((byte)(0x2c)), unchecked((byte)(0x4b)), unchecked((byte)(0x1d)), unchecked((byte)(0x81)), unchecked((byte)(0x15)), unchecked((byte)(0xf4)), unchecked((byte)(0x23)), unchecked((byte)(0xd6)), unchecked((byte)(0xea)), unchecked((byte)(0xe1)), unchecked((byte)(0x67)), unchecked((byte)(0xf1)), unchecked((byte)(0x7f)), unchecked((byte)(0xfe)), unchecked((byte)(0xda)), unchecked((byte)(0x3c)), unchecked((byte)(0x07)), unchecked((byte)(0x53)), unchecked((byte)(0x6a)), unchecked((byte)(0x84)), unchecked((byte)(0x9c)), unchecked((byte)(0xcb)), unchecked((byte)(0x02)), unchecked((byte)(0x83)), unchecked((byte)(0x33)), unchecked((byte)(0xdd)), unchecked((byte)(0x35)), unchecked((byte)(0xe2)), unchecked((byte)(0x59)), unchecked((byte)(0x5a)), unchecked((byte)(0x98)), unchecked((byte)(0xa5)), unchecked((byte)(0x92)), unchecked((byte)(0x64)), unchecked((byte)(0x04)), unchecked((byte)(0x06)), unchecked((byte)(0x10)), unchecked((byte)(0x4d)), unchecked((byte)(0x1c)), unchecked((byte)(0x97)), unchecked((byte)(0x08)), unchecked((byte)(0x31)), unchecked((byte)(0xee)), unchecked((byte)(0xab)), unchecked((byte)(0x05)), unchecked((byte)(0xaf)), unchecked((byte)(0x79)), unchecked((byte)(0xa0)), unchecked((byte)(0x18)), unchecked((byte)(0x46)), unchecked((byte)(0x6d)), unchecked((byte)(0xfc)), unchecked((byte)(0x89)), unchecked((byte)(0xd4)), unchecked((byte)(0xc7)), unchecked((byte)(0xff)), unchecked((byte)(0xf0)), unchecked((byte)(0xcf)), unchecked((byte)(0x42)), unchecked((byte)(0x91)), unchecked((byte)(0xf8)), unchecked((byte)(0x68)), unchecked((byte)(0x0a)), unchecked((byte)(0x65)), unchecked((byte)(0x8e)), unchecked((byte)(0xb6)), unchecked((byte)(0xfd)), unchecked((byte)(0xc3)), unchecked((byte)(0xef)), unchecked((byte)(0x78)), unchecked((byte)(0x4c)), unchecked((byte)(0xcc)), unchecked((byte)(0x9e)), unchecked((byte)(0x30)), unchecked((byte)(0x2e)), unchecked((byte)(0xbc)), unchecked((byte)(0x0b)), unchecked((byte)(0x54)), unchecked((byte)(0x1a)), unchecked((byte)(0xa6)), unchecked((byte)(0xbb)), unchecked((byte)(0x26)), unchecked((byte)(0x80)), unchecked((byte)(0x48)), unchecked((byte)(0x94)), unchecked((byte)(0x32)), unchecked((byte)(0x7d)), unchecked((byte)(0xa7)), unchecked((byte)(0x3f)), unchecked((byte)(0xae)), unchecked((byte)(0x22)), unchecked((byte)(0x3d)), unchecked((byte)(0x66)), unchecked((byte)(0xaa)), unchecked((byte)(0xf6)), unchecked((byte)(0x00)), unchecked((byte)(0x5d)), unchecked((byte)(0xbd)), unchecked((byte)(0x4a)), unchecked((byte)(0xe0)), unchecked((byte)(0x3b)), unchecked((byte)(0xb4)), unchecked((byte)(0x17)), unchecked((byte)(0x8b)), unchecked((byte)(0x9f)), unchecked((byte)(0x76)), unchecked((byte)(0xb0)), unchecked((byte)(0x24)), unchecked((byte)(0x9a)), unchecked((byte)(0x25)), unchecked((byte)(0x63)), unchecked((byte)(0xdb)), unchecked((byte)(0xeb)), unchecked((byte)(0x7a)), unchecked((byte)(0x3e)), unchecked((byte)(0x5c)), unchecked((byte)(0xb3)), unchecked((byte)(0xb1)), unchecked((byte)(0x29)), unchecked((byte)(0xf2)), unchecked((byte)(0xca)), unchecked((byte)(0x58)), unchecked((byte)(0x6e)), unchecked((byte)(0xd8)), unchecked((byte)(0xa8)), unchecked((byte)(0x2f)), unchecked((byte)(0x75)), unchecked((byte)(0xdf)), unchecked((byte)(0x14)), unchecked((byte)(0xfb)), unchecked((byte)(0x13)), unchecked((byte)(0x49)), unchecked((byte)(0x88)), unchecked((byte)(0xb2)), unchecked((byte)(0xec)), unchecked((byte)(0xe4)), unchecked((byte)(0x34)), unchecked((byte)(0x2d)), unchecked((byte)(0x96)), unchecked((byte)(0xc6)), unchecked((byte)(0x3a)), unchecked((byte)(0xed)), unchecked((byte)(0x95)), unchecked((byte)(0x0e)), unchecked((byte)(0xe5)), unchecked((byte)(0x85)), unchecked((byte)(0x6b)), unchecked((byte)(0x40)), unchecked((byte)(0x21)), unchecked((byte)(0x9b)), unchecked((byte)(0x09)), unchecked((byte)(0x19)), unchecked((byte)(0x2b)), unchecked((byte)(0x52)), unchecked((byte)(0xde)), unchecked((byte)(0x45)), unchecked((byte)(0xa3)), unchecked((byte)(0xfa)), unchecked((byte)(0x51)), unchecked((byte)(0xc2)), unchecked((byte)(0xb5)), unchecked((byte)(0xd1)), unchecked((byte)(0x90)), unchecked((byte)(0xb9)), unchecked((byte)(0xf3)), unchecked((byte)(0x37)), unchecked((byte)(0xc1)), unchecked((byte)(0x0d)), unchecked((byte)(0xba)), unchecked((byte)(0x41)), unchecked((byte)(0x11)), unchecked((byte)(0x38)), unchecked((byte)(0x7b)), unchecked((byte)(0xbe)), unchecked((byte)(0xd0)), unchecked((byte)(0xd5)), unchecked((byte)(0x69)), unchecked((byte)(0x36)), unchecked((byte)(0xc8)), unchecked((byte)(0x62)), unchecked((byte)(0x1b)), unchecked((byte)(0x82)), unchecked((byte)(0x8f)) };

	private static readonly byte[] T1 = new byte[] { unchecked((byte)(0x83)), unchecked((byte)(0xf2)), unchecked((byte)(0x2a)), unchecked((byte)(0xeb)), unchecked((byte)(0xe9)), unchecked((byte)(0xbf)), unchecked((byte)(0x7b)), unchecked((byte)(0x9c)), unchecked((byte)(0x34)), unchecked((byte)(0x96)), unchecked((byte)(0x8d)), unchecked((byte)(0x98)), unchecked((byte)(0xb9)), unchecked((byte)(0x69)), unchecked((byte)(0x8c)), unchecked((byte)(0x29)), unchecked((byte)(0x3d)), unchecked((byte)(0x88)), unchecked((byte)(0x68)), unchecked((byte)(0x06)), unchecked((byte)(0x39)), unchecked((byte)(0x11)), unchecked((byte)(0x4c)), unchecked((byte)(0x0e)), unchecked((byte)(0xa0)), unchecked((byte)(0x56)), unchecked((byte)(0x40)), unchecked((byte)(0x92)), unchecked((byte)(0x15)), unchecked((byte)(0xbc)), unchecked((byte)(0xb3)), unchecked((byte)(0xdc)), unchecked((byte)(0x6f)), unchecked((byte)(0xf8)), unchecked((byte)(0x26)), unchecked((byte)(0xba)), unchecked((byte)(0xbe)), unchecked((byte)(0xbd)), unchecked((byte)(0x31)), unchecked((byte)(0xfb)), unchecked((byte)(0xc3)), unchecked((byte)(0xfe)), unchecked((byte)(0x80)), unchecked((byte)(0x61)), unchecked((byte)(0xe1)), unchecked((byte)(0x7a)), unchecked((byte)(0x32)), unchecked((byte)(0xd2)), unchecked((byte)(0x70)), unchecked((byte)(0x20)), unchecked((byte)(0xa1)), unchecked((byte)(0x45)), unchecked((byte)(0xec)), unchecked((byte)(0xd9)), unchecked((byte)(0x1a)), unchecked((byte)(0x5d)), unchecked((byte)(0xb4)), unchecked((byte)(0xd8)), unchecked((byte)(0x09)), unchecked((byte)(0xa5)), unchecked((byte)(0x55)), unchecked((byte)(0x8e)), unchecked((byte)(0x37)), unchecked((byte)(0x76)), unchecked((byte)(0xa9)), unchecked((byte)(0x67)), unchecked((byte)(0x10)), unchecked((byte)(0x17)), unchecked((byte)(0x36)), unchecked((byte)(0x65)), unchecked((byte)(0xb1)), unchecked((byte)(0x95)), unchecked((byte)(0x62)), unchecked((byte)(0x59)), unchecked((byte)(0x74)), unchecked((byte)(0xa3)), unchecked((byte)(0x50)), unchecked((byte)(0x2f)), unchecked((byte)(0x4b)), unchecked((byte)(0xc8)), unchecked((byte)(0xd0)), unchecked((byte)(0x8f)), unchecked((byte)(0xcd)), unchecked((byte)(0xd4)), unchecked((byte)(0x3c)), unchecked((byte)(0x86)), unchecked((byte)(0x12)), unchecked((byte)(0x1d)), unchecked((byte)(0x23)), unchecked((byte)(0xef)), unchecked((byte)(0xf4)), unchecked((byte)(0x53)), unchecked((byte)(0x19)), unchecked((byte)(0x35)), unchecked((byte)(0xe6)), unchecked((byte)(0x7f)), unchecked((byte)(0x5e)), unchecked((byte)(0xd6)), unchecked((byte)(0x79)), unchecked((byte)(0x51)), unchecked((byte)(0x22)), unchecked((byte)(0x14)), unchecked((byte)(0xf7)), unchecked((byte)(0x1e)), unchecked((byte)(0x4a)), unchecked((byte)(0x42)), unchecked((byte)(0x9b)), unchecked((byte)(0x41)), unchecked((byte)(0x73)), unchecked((byte)(0x2d)), unchecked((byte)(0xc1)), unchecked((byte)(0x5c)), unchecked((byte)(0xa6)), unchecked((byte)(0xa2)), unchecked((byte)(0xe0)), unchecked((byte)(0x2e)), unchecked((byte)(0xd3)), unchecked((byte)(0x28)), unchecked((byte)(0xbb)), unchecked((byte)(0xc9)), unchecked((byte)(0xae)), unchecked((byte)(0x6a)), unchecked((byte)(0xd1)), unchecked((byte)(0x5a)), unchecked((byte)(0x30)), unchecked((byte)(0x90)), unchecked((byte)(0x84)), unchecked((byte)(0xf9)), unchecked((byte)(0xb2)), unchecked((byte)(0x58)), unchecked((byte)(0xcf)), unchecked((byte)(0x7e)), unchecked((byte)(0xc5)), unchecked((byte)(0xcb)), unchecked((byte)(0x97)), unchecked((byte)(0xe4)), unchecked((byte)(0x16)), unchecked((byte)(0x6c)), unchecked((byte)(0xfa)), unchecked((byte)(0xb0)), unchecked((byte)(0x6d)), unchecked((byte)(0x1f)), unchecked((byte)(0x52)), unchecked((byte)(0x99)), unchecked((byte)(0x0d)), unchecked((byte)(0x4e)), unchecked((byte)(0x03)), unchecked((byte)(0x91)), unchecked((byte)(0xc2)), unchecked((byte)(0x4d)), unchecked((byte)(0x64)), unchecked((byte)(0x77)), unchecked((byte)(0x9f)), unchecked((byte)(0xdd)), unchecked((byte)(0xc4)), unchecked((byte)(0x49)), unchecked((byte)(0x8a)), unchecked((byte)(0x9a)), unchecked((byte)(0x24)), unchecked((byte)(0x38)), unchecked((byte)(0xa7)), unchecked((byte)(0x57)), unchecked((byte)(0x85)), unchecked((byte)(0xc7)), unchecked((byte)(0x7c)), unchecked((byte)(0x7d)), unchecked((byte)(0xe7)), unchecked((byte)(0xf6)), unchecked((byte)(0xb7)), unchecked((byte)(0xac)), unchecked((byte)(0x27)), unchecked((byte)(0x46)), unchecked((byte)(0xde)), unchecked((byte)(0xdf)), unchecked((byte)(0x3b)), unchecked((byte)(0xd7)), unchecked((byte)(0x9e)), unchecked((byte)(0x2b)), unchecked((byte)(0x0b)), unchecked((byte)(0xd5)), unchecked((byte)(0x13)), unchecked((byte)(0x75)), unchecked((byte)(0xf0)), unchecked((byte)(0x72)), unchecked((byte)(0xb6)), unchecked((byte)(0x9d)), unchecked((byte)(0x1b)), unchecked((byte)(0x01)), unchecked((byte)(0x3f)), unchecked((byte)(0x44)), unchecked((byte)(0xe5)), unchecked((byte)(0x87)), unchecked((byte)(0xfd)), unchecked((byte)(0x07)), unchecked((byte)(0xf1)), unchecked((byte)(0xab)), unchecked((byte)(0x94)), unchecked((byte)(0x18)), unchecked((byte)(0xea)), unchecked((byte)(0xfc)), unchecked((byte)(0x3a)), unchecked((byte)(0x82)), unchecked((byte)(0x5f)), unchecked((byte)(0x05)), unchecked((byte)(0x54)), unchecked((byte)(0xdb)), unchecked((byte)(0x00)), unchecked((byte)(0x8b)), unchecked((byte)(0xe3)), unchecked((byte)(0x48)), unchecked((byte)(0x0c)), unchecked((byte)(0xca)), unchecked((byte)(0x78)), unchecked((byte)(0x89)), unchecked((byte)(0x0a)), unchecked((byte)(0xff)), unchecked((byte)(0x3e)), unchecked((byte)(0x5b)), unchecked((byte)(0x81)), unchecked((byte)(0xee)), unchecked((byte)(0x71)), unchecked((byte)(0xe2)), unchecked((byte)(0xda)), unchecked((byte)(0x2c)), unchecked((byte)(0xb8)), unchecked((byte)(0xb5)), unchecked((byte)(0xcc)), unchecked((byte)(0x6e)), unchecked((byte)(0xa8)), unchecked((byte)(0x6b)), unchecked((byte)(0xad)), unchecked((byte)(0x60)), unchecked((byte)(0xc6)), unchecked((byte)(0x08)), unchecked((byte)(0x04)), unchecked((byte)(0x02)), unchecked((byte)(0xe8)), unchecked((byte)(0xf5)), unchecked((byte)(0x4f)), unchecked((byte)(0xa4)), unchecked((byte)(0xf3)), unchecked((byte)(0xc0)), unchecked((byte)(0xce)), unchecked((byte)(0x43)), unchecked((byte)(0x25)), unchecked((byte)(0x1c)), unchecked((byte)(0x21)), unchecked((byte)(0x33)), unchecked((byte)(0x0f)), unchecked((byte)(0xaf)), unchecked((byte)(0x47)), unchecked((byte)(0xed)), unchecked((byte)(0x66)), unchecked((byte)(0x63)), unchecked((byte)(0x93)), unchecked((byte)(0xaa)) };

	private static readonly byte[] T2 = new byte[] { unchecked((byte)(0x45)), unchecked((byte)(0xd4)), unchecked((byte)(0x0b)), unchecked((byte)(0x43)), unchecked((byte)(0xf1)), unchecked((byte)(0x72)), unchecked((byte)(0xed)), unchecked((byte)(0xa4)), unchecked((byte)(0xc2)), unchecked((byte)(0x38)), unchecked((byte)(0xe6)), unchecked((byte)(0x71)), unchecked((byte)(0xfd)), unchecked((byte)(0xb6)), unchecked((byte)(0x3a)), unchecked((byte)(0x95)), unchecked((byte)(0x50)), unchecked((byte)(0x44)), unchecked((byte)(0x4b)), unchecked((byte)(0xe2)), unchecked((byte)(0x74)), unchecked((byte)(0x6b)), unchecked((byte)(0x1e)), unchecked((byte)(0x11)), unchecked((byte)(0x5a)), unchecked((byte)(0xc6)), unchecked((byte)(0xb4)), unchecked((byte)(0xd8)), unchecked((byte)(0xa5)), unchecked((byte)(0x8a)), unchecked((byte)(0x70)), unchecked((byte)(0xa3)), unchecked((byte)(0xa8)), unchecked((byte)(0xfa)), unchecked((byte)(0x05)), unchecked((byte)(0xd9)), unchecked((byte)(0x97)), unchecked((byte)(0x40)), unchecked((byte)(0xc9)), unchecked((byte)(0x90)), unchecked((byte)(0x98)), unchecked((byte)(0x8f)), unchecked((byte)(0xdc)), unchecked((byte)(0x12)), unchecked((byte)(0x31)), unchecked((byte)(0x2c)), unchecked((byte)(0x47)), unchecked((byte)(0x6a)), unchecked((byte)(0x99)), unchecked((byte)(0xae)), unchecked((byte)(0xc8)), unchecked((byte)(0x7f)), unchecked((byte)(0xf9)), unchecked((byte)(0x4f)), unchecked((byte)(0x5d)), unchecked((byte)(0x96)), unchecked((byte)(0x6f)), unchecked((byte)(0xf4)), unchecked((byte)(0xb3)), unchecked((byte)(0x39)), unchecked((byte)(0x21)), unchecked((byte)(0xda)), unchecked((byte)(0x9c)), unchecked((byte)(0x85)), unchecked((byte)(0x9e)), unchecked((byte)(0x3b)), unchecked((byte)(0xf0)), unchecked((byte)(0xbf)), unchecked((byte)(0xef)), unchecked((byte)(0x06)), unchecked((byte)(0xee)), unchecked((byte)(0xe5)), unchecked((byte)(0x5f)), unchecked((byte)(0x20)), unchecked((byte)(0x10)), unchecked((byte)(0xcc)), unchecked((byte)(0x3c)), unchecked((byte)(0x54)), unchecked((byte)(0x4a)), unchecked((byte)(0x52)), unchecked((byte)(0x94)), unchecked((byte)(0x0e)), unchecked((byte)(0xc0)), unchecked((byte)(0x28)), unchecked((byte)(0xf6)), unchecked((byte)(0x56)), unchecked((byte)(0x60)), unchecked((byte)(0xa2)), unchecked((byte)(0xe3)), unchecked((byte)(0x0f)), unchecked((byte)(0xec)), unchecked((byte)(0x9d)), unchecked((byte)(0x24)), unchecked((byte)(0x83)), unchecked((byte)(0x7e)), unchecked((byte)(0xd5)), unchecked((byte)(0x7c)), unchecked((byte)(0xeb)), unchecked((byte)(0x18)), unchecked((byte)(0xd7)), unchecked((byte)(0xcd)), unchecked((byte)(0xdd)), unchecked((byte)(0x78)), unchecked((byte)(0xff)), unchecked((byte)(0xdb)), unchecked((byte)(0xa1)), unchecked((byte)(0x09)), unchecked((byte)(0xd0)), unchecked((byte)(0x76)), unchecked((byte)(0x84)), unchecked((byte)(0x75)), unchecked((byte)(0xbb)), unchecked((byte)(0x1d)), unchecked((byte)(0x1a)), unchecked((byte)(0x2f)), unchecked((byte)(0xb0)), unchecked((byte)(0xfe)), unchecked((byte)(0xd6)), unchecked((byte)(0x34)), unchecked((byte)(0x63)), unchecked((byte)(0x35)), unchecked((byte)(0xd2)), unchecked((byte)(0x2a)), unchecked((byte)(0x59)), unchecked((byte)(0x6d)), unchecked((byte)(0x4d)), unchecked((byte)(0x77)), unchecked((byte)(0xe7)), unchecked((byte)(0x8e)), unchecked((byte)(0x61)), unchecked((byte)(0xcf)), unchecked((byte)(0x9f)), unchecked((byte)(0xce)), unchecked((byte)(0x27)), unchecked((byte)(0xf5)), unchecked((byte)(0x80)), unchecked((byte)(0x86)), unchecked((byte)(0xc7)), unchecked((byte)(0xa6)), unchecked((byte)(0xfb)), unchecked((byte)(0xf8)), unchecked((byte)(0x87)), unchecked((byte)(0xab)), unchecked((byte)(0x62)), unchecked((byte)(0x3f)), unchecked((byte)(0xdf)), unchecked((byte)(0x48)), unchecked((byte)(0x00)), unchecked((byte)(0x14)), unchecked((byte)(0x9a)), unchecked((byte)(0xbd)), unchecked((byte)(0x5b)), unchecked((byte)(0x04)), unchecked((byte)(0x92)), unchecked((byte)(0x02)), unchecked((byte)(0x25)), unchecked((byte)(0x65)), unchecked((byte)(0x4c)), unchecked((byte)(0x53)), unchecked((byte)(0x0c)), unchecked((byte)(0xf2)), unchecked((byte)(0x29)), unchecked((byte)(0xaf)), unchecked((byte)(0x17)), unchecked((byte)(0x6c)), unchecked((byte)(0x41)), unchecked((byte)(0x30)), unchecked((byte)(0xe9)), unchecked((byte)(0x93)), unchecked((byte)(0x55)), unchecked((byte)(0xf7)), unchecked((byte)(0xac)), unchecked((byte)(0x68)), unchecked((byte)(0x26)), unchecked((byte)(0xc4)), unchecked((byte)(0x7d)), unchecked((byte)(0xca)), unchecked((byte)(0x7a)), unchecked((byte)(0x3e)), unchecked((byte)(0xa0)), unchecked((byte)(0x37)), unchecked((byte)(0x03)), unchecked((byte)(0xc1)), unchecked((byte)(0x36)), unchecked((byte)(0x69)), unchecked((byte)(0x66)), unchecked((byte)(0x08)), unchecked((byte)(0x16)), unchecked((byte)(0xa7)), unchecked((byte)(0xbc)), unchecked((byte)(0xc5)), unchecked((byte)(0xd3)), unchecked((byte)(0x22)), unchecked((byte)(0xb7)), unchecked((byte)(0x13)), unchecked((byte)(0x46)), unchecked((byte)(0x32)), unchecked((byte)(0xe8)), unchecked((byte)(0x57)), unchecked((byte)(0x88)), unchecked((byte)(0x2b)), unchecked((byte)(0x81)), unchecked((byte)(0xb2)), unchecked((byte)(0x4e)), unchecked((byte)(0x64)), unchecked((byte)(0x1c)), unchecked((byte)(0xaa)), unchecked((byte)(0x91)), unchecked((byte)(0x58)), unchecked((byte)(0x2e)), unchecked((byte)(0x9b)), unchecked((byte)(0x5c)), unchecked((byte)(0x1b)), unchecked((byte)(0x51)), unchecked((byte)(0x73)), unchecked((byte)(0x42)), unchecked((byte)(0x23)), unchecked((byte)(0x01)), unchecked((byte)(0x6e)), unchecked((byte)(0xf3)), unchecked((byte)(0x0d)), unchecked((byte)(0xbe)), unchecked((byte)(0x3d)), unchecked((byte)(0x0a)), unchecked((byte)(0x2d)), unchecked((byte)(0x1f)), unchecked((byte)(0x67)), unchecked((byte)(0x33)), unchecked((byte)(0x19)), unchecked((byte)(0x7b)), unchecked((byte)(0x5e)), unchecked((byte)(0xea)), unchecked((byte)(0xde)), unchecked((byte)(0x8b)), unchecked((byte)(0xcb)), unchecked((byte)(0xa9)), unchecked((byte)(0x8c)), unchecked((byte)(0x8d)), unchecked((byte)(0xad)), unchecked((byte)(0x49)), unchecked((byte)(0x82)), unchecked((byte)(0xe4)), unchecked((byte)(0xba)), unchecked((byte)(0xc3)), unchecked((byte)(0x15)), unchecked((byte)(0xd1)), unchecked((byte)(0xe0)), unchecked((byte)(0x89)), unchecked((byte)(0xfc)), unchecked((byte)(0xb1)), unchecked((byte)(0xb9)), unchecked((byte)(0xb5)), unchecked((byte)(0x07)), unchecked((byte)(0x79)), unchecked((byte)(0xb8)), unchecked((byte)(0xe1)) };

	private static readonly byte[] T3 = new byte[] { unchecked((byte)(0xb2)), unchecked((byte)(0xb6)), unchecked((byte)(0x23)), unchecked((byte)(0x11)), unchecked((byte)(0xa7)), unchecked((byte)(0x88)), unchecked((byte)(0xc5)), unchecked((byte)(0xa6)), unchecked((byte)(0x39)), unchecked((byte)(0x8f)), unchecked((byte)(0xc4)), unchecked((byte)(0xe8)), unchecked((byte)(0x73)), unchecked((byte)(0x22)), unchecked((byte)(0x43)), unchecked((byte)(0xc3)), unchecked((byte)(0x82)), unchecked((byte)(0x27)), unchecked((byte)(0xcd)), unchecked((byte)(0x18)), unchecked((byte)(0x51)), unchecked((byte)(0x62)), unchecked((byte)(0x2d)), unchecked((byte)(0xf7)), unchecked((byte)(0x5c)), unchecked((byte)(0x0e)), unchecked((byte)(0x3b)), unchecked((byte)(0xfd)), unchecked((byte)(0xca)), unchecked((byte)(0x9b)), unchecked((byte)(0x0d)), unchecked((byte)(0x0f)), unchecked((byte)(0x79)), unchecked((byte)(0x8c)), unchecked((byte)(0x10)), unchecked((byte)(0x4c)), unchecked((byte)(0x74)), unchecked((byte)(0x1c)), unchecked((byte)(0x0a)), unchecked((byte)(0x8e)), unchecked((byte)(0x7c)), unchecked((byte)(0x94)), unchecked((byte)(0x07)), unchecked((byte)(0xc7)), unchecked((byte)(0x5e)), unchecked((byte)(0x14)), unchecked((byte)(0xa1)), unchecked((byte)(0x21)), unchecked((byte)(0x57)), unchecked((byte)(0x50)), unchecked((byte)(0x4e)), unchecked((byte)(0xa9)), unchecked((byte)(0x80)), unchecked((byte)(0xd9)), unchecked((byte)(0xef)), unchecked((byte)(0x64)), unchecked((byte)(0x41)), unchecked((byte)(0xcf)), unchecked((byte)(0x3c)), unchecked((byte)(0xee)), unchecked((byte)(0x2e)), unchecked((byte)(0x13)), unchecked((byte)(0x29)), unchecked((byte)(0xba)), unchecked((byte)(0x34)), unchecked((byte)(0x5a)), unchecked((byte)(0xae)), unchecked((byte)(0x8a)), unchecked((byte)(0x61)), unchecked((byte)(0x33)), unchecked((byte)(0x12)), unchecked((byte)(0xb9)), unchecked((byte)(0x55)), unchecked((byte)(0xa8)), unchecked((byte)(0x15)), unchecked((byte)(0x05)), unchecked((byte)(0xf6)), unchecked((byte)(0x03)), unchecked((byte)(0x06)), unchecked((byte)(0x49)), unchecked((byte)(0xb5)), unchecked((byte)(0x25)), unchecked((byte)(0x09)), unchecked((byte)(0x16)), unchecked((byte)(0x0c)), unchecked((byte)(0x2a)), unchecked((byte)(0x38)), unchecked((byte)(0xfc)), unchecked((byte)(0x20)), unchecked((byte)(0xf4)), unchecked((byte)(0xe5)), unchecked((byte)(0x7f)), unchecked((byte)(0xd7)), unchecked((byte)(0x31)), unchecked((byte)(0x2b)), unchecked((byte)(0x66)), unchecked((byte)(0x6f)), unchecked((byte)(0xff)), unchecked((byte)(0x72)), unchecked((byte)(0x86)), unchecked((byte)(0xf0)), unchecked((byte)(0xa3)), unchecked((byte)(0x2f)), unchecked((byte)(0x78)), unchecked((byte)(0x00)), unchecked((byte)(0xbc)), unchecked((byte)(0xcc)), unchecked((byte)(0xe2)), unchecked((byte)(0xb0)), unchecked((byte)(0xf1)), unchecked((byte)(0x42)), unchecked((byte)(0xb4)), unchecked((byte)(0x30)), unchecked((byte)(0x5f)), unchecked((byte)(0x60)), unchecked((byte)(0x04)), unchecked((byte)(0xec)), unchecked((byte)(0xa5)), unchecked((byte)(0xe3)), unchecked((byte)(0x8b)), unchecked((byte)(0xe7)), unchecked((byte)(0x1d)), unchecked((byte)(0xbf)), unchecked((byte)(0x84)), unchecked((byte)(0x7b)), unchecked((byte)(0xe6)), unchecked((byte)(0x81)), unchecked((byte)(0xf8)), unchecked((byte)(0xde)), unchecked((byte)(0xd8)), unchecked((byte)(0xd2)), unchecked((byte)(0x17)), unchecked((byte)(0xce)), unchecked((byte)(0x4b)), unchecked((byte)(0x47)), unchecked((byte)(0xd6)), unchecked((byte)(0x69)), unchecked((byte)(0x6c)), unchecked((byte)(0x19)), unchecked((byte)(0x99)), unchecked((byte)(0x9a)), unchecked((byte)(0x01)), unchecked((byte)(0xb3)), unchecked((byte)(0x85)), unchecked((byte)(0xb1)), unchecked((byte)(0xf9)), unchecked((byte)(0x59)), unchecked((byte)(0xc2)), unchecked((byte)(0x37)), unchecked((byte)(0xe9)), unchecked((byte)(0xc8)), unchecked((byte)(0xa0)), unchecked((byte)(0xed)), unchecked((byte)(0x4f)), unchecked((byte)(0x89)), unchecked((byte)(0x68)), unchecked((byte)(0x6d)), unchecked((byte)(0xd5)), unchecked((byte)(0x26)), unchecked((byte)(0x91)), unchecked((byte)(0x87)), unchecked((byte)(0x58)), unchecked((byte)(0xbd)), unchecked((byte)(0xc9)), unchecked((byte)(0x98)), unchecked((byte)(0xdc)), unchecked((byte)(0x75)), unchecked((byte)(0xc0)), unchecked((byte)(0x76)), unchecked((byte)(0xf5)), unchecked((byte)(0x67)), unchecked((byte)(0x6b)), unchecked((byte)(0x7e)), unchecked((byte)(0xeb)), unchecked((byte)(0x52)), unchecked((byte)(0xcb)), unchecked((byte)(0xd1)), unchecked((byte)(0x5b)), unchecked((byte)(0x9f)), unchecked((byte)(0x0b)), unchecked((byte)(0xdb)), unchecked((byte)(0x40)), unchecked((byte)(0x92)), unchecked((byte)(0x1a)), unchecked((byte)(0xfa)), unchecked((byte)(0xac)), unchecked((byte)(0xe4)), unchecked((byte)(0xe1)), unchecked((byte)(0x71)), unchecked((byte)(0x1f)), unchecked((byte)(0x65)), unchecked((byte)(0x8d)), unchecked((byte)(0x97)), unchecked((byte)(0x9e)), unchecked((byte)(0x95)), unchecked((byte)(0x90)), unchecked((byte)(0x5d)), unchecked((byte)(0xb7)), unchecked((byte)(0xc1)), unchecked((byte)(0xaf)), unchecked((byte)(0x54)), unchecked((byte)(0xfb)), unchecked((byte)(0x02)), unchecked((byte)(0xe0)), unchecked((byte)(0x35)), unchecked((byte)(0xbb)), unchecked((byte)(0x3a)), unchecked((byte)(0x4d)), unchecked((byte)(0xad)), unchecked((byte)(0x2c)), unchecked((byte)(0x3d)), unchecked((byte)(0x56)), unchecked((byte)(0x08)), unchecked((byte)(0x1b)), unchecked((byte)(0x4a)), unchecked((byte)(0x93)), unchecked((byte)(0x6a)), unchecked((byte)(0xab)), unchecked((byte)(0xb8)), unchecked((byte)(0x7a)), unchecked((byte)(0xf2)), unchecked((byte)(0x7d)), unchecked((byte)(0xda)), unchecked((byte)(0x3f)), unchecked((byte)(0xfe)), unchecked((byte)(0x3e)), unchecked((byte)(0xbe)), unchecked((byte)(0xea)), unchecked((byte)(0xaa)), unchecked((byte)(0x44)), unchecked((byte)(0xc6)), unchecked((byte)(0xd0)), unchecked((byte)(0x36)), unchecked((byte)(0x48)), unchecked((byte)(0x70)), unchecked((byte)(0x96)), unchecked((byte)(0x77)), unchecked((byte)(0x24)), unchecked((byte)(0x53)), unchecked((byte)(0xdf)), unchecked((byte)(0xf3)), unchecked((byte)(0x83)), unchecked((byte)(0x28)), unchecked((byte)(0x32)), unchecked((byte)(0x45)), unchecked((byte)(0x1e)), unchecked((byte)(0xa4)), unchecked((byte)(0xd3)), unchecked((byte)(0xa2)), unchecked((byte)(0x46)), unchecked((byte)(0x6e)), unchecked((byte)(0x9c)), unchecked((byte)(0xdd)), unchecked((byte)(0x63)), unchecked((byte)(0xd4)), unchecked((byte)(0x9d)) };
}
