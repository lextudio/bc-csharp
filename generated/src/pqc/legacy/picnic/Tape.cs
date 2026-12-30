namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class Tape {
	internal byte[][] tapes;

	internal int pos;

	internal int nTapes;

	private PicnicEngine engine;

	public Tape(PicnicEngine engine) {
		this.engine = engine;
		tapes = Arrays.New<byte>(engine.numMPCParties, 2 * engine.andSizeBytes);
		pos = 0;
		nTapes = engine.numMPCParties;
	}

	protected internal virtual void SetAuxBits(byte[] input) {
		int last = engine.numMPCParties - 1;
		int pos = 0;
		int n = engine.stateSizeBits;
		for (int j = 0; j < engine.numRounds; j++) {
			for (int i = 0; i < n; i++) {
				Utils.SetBit(this.tapes[last], n + n * 2 * j + i, Utils.GetBit(input, pos++));
			}
		}
	}

	/* Input is the tapes for one parallel repitition; i.e., tapes[t]
	 * Updates the random tapes of all players with the mask values for the output of
	 * AND gates, and computes the N-th party's share such that the AND gate invariant
	 * holds on the mask values.
	 */
	protected internal virtual void ComputeAuxTape(byte[] inputs) {
		int[] roundKey = new int[PicnicEngine.LOWMC_MAX_WORDS];
		int[] x = new int[PicnicEngine.LOWMC_MAX_WORDS];
		int[] y = new int[PicnicEngine.LOWMC_MAX_WORDS];
		int[] key = new int[PicnicEngine.LOWMC_MAX_WORDS];
		int[] key0 = new int[PicnicEngine.LOWMC_MAX_WORDS];
		key0[engine.stateSizeWords - 1] = 0;
		TapesToParityBits((uint[])(object)(key0), engine.stateSizeBits);
		//        System.out.print("key0: ");
		//        for (int i = 0; i < key0.length; i++)
		//        {System.out.printf("%08x ", key0[i]);}System.out.println();
		// key = key0 x KMatrix[0]^(-1)
		KMatricesWithPointer current = engine._lowmcConstants.KMatrixInv(engine);
		engine.matrix_mul((uint[])(object)(key), (uint[])(object)(key0), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
		//        System.out.print("key: ");
		//        for (int i = 0; i < key0.length; i++)
		//        {System.out.printf("%08x ", key[i]);}System.out.println();
		if (inputs != null) {
			Pack.IntToLittleEndian(key, 0, engine.stateSizeWords, inputs, 0);
		}
		for (int r = engine.numRounds; r > 0; r--) {
			current = engine._lowmcConstants.KMatrix(engine, r);
			engine.matrix_mul((uint[])(object)(roundKey), (uint[])(object)(key), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			// roundKey = key * KMatrix(r)
			engine.xor_array((uint[])(object)(x), (uint[])(object)(x), (uint[])(object)(roundKey), 0);
			current = engine._lowmcConstants.LMatrixInv(engine, r - 1);
			engine.matrix_mul((uint[])(object)(y), (uint[])(object)(x), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			if (r == 1) {
				// Use key as input
				JavaSystem.Arraycopy(key0, 0, x, 0, key0.Length);
			}
			else {
				this.pos = engine.stateSizeBits * 2 * (r - 1);
				// Read input mask shares from tapes
				TapesToParityBits((uint[])(object)(x), engine.stateSizeBits);
			}
			this.pos = engine.stateSizeBits * 2 * (r - 1) + engine.stateSizeBits;
			engine.aux_mpc_sbox((uint[])(object)(x), (uint[])(object)(y), this);
		}
		// Reset the random tape counter so that the online execution uses the
		// same random bits as when computing the aux shares
		this.pos = 0;
	}

	private void TapesToParityBits(uint[] output, int outputBitLen) {
		int[] output_ = ((int[])(object)output);
		for (int i = 0; i < outputBitLen; i++) {
			Utils.SetBitInWordArray(output_, i, Utils.Parity16(unchecked((int)(TapesToWord()))));
		}
	}

	protected internal virtual uint TapesToWord() {
		//        byte[] shares = new byte[4];
		//
		//        for (int i = 0; i < 16; i++)
		//        {
		//            byte bit = Utils.getBit(this.tapes[i], this.pos);
		//            Utils.setBit(shares, i, bit);
		//        }
		//        this.pos++;
		//        return Pack.littleEndianToInt(shares, 0);
		int shares = 0;
		int arrayPos = pos >>> 3;
		int bitPos = (pos & 7) ^ 7;
		int bitMask = 1 << bitPos;
		shares |= ((sbyte)tapes[0][arrayPos] & bitMask) << 7;
		shares |= ((sbyte)tapes[1][arrayPos] & bitMask) << 6;
		shares |= ((sbyte)tapes[2][arrayPos] & bitMask) << 5;
		shares |= ((sbyte)tapes[3][arrayPos] & bitMask) << 4;
		shares |= ((sbyte)tapes[4][arrayPos] & bitMask) << 3;
		shares |= ((sbyte)tapes[5][arrayPos] & bitMask) << 2;
		shares |= ((sbyte)tapes[6][arrayPos] & bitMask) << 1;
		shares |= ((sbyte)tapes[7][arrayPos] & bitMask) << 0;
		shares |= ((sbyte)tapes[8][arrayPos] & bitMask) << 15;
		shares |= ((sbyte)tapes[9][arrayPos] & bitMask) << 14;
		shares |= ((sbyte)tapes[10][arrayPos] & bitMask) << 13;
		shares |= ((sbyte)tapes[11][arrayPos] & bitMask) << 12;
		shares |= ((sbyte)tapes[12][arrayPos] & bitMask) << 11;
		shares |= ((sbyte)tapes[13][arrayPos] & bitMask) << 10;
		shares |= ((sbyte)tapes[14][arrayPos] & bitMask) << 9;
		shares |= ((sbyte)tapes[15][arrayPos] & bitMask) << 8;
		this.pos++;
		return unchecked((uint)(shares >>> bitPos));
	}
}
