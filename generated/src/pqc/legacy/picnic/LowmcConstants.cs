namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;

public abstract partial class LowmcConstants {
	protected int[] linearMatrices;

	protected int[] roundConstants;

	protected int[] keyMatrices;

	protected KMatrices _LMatrix;

	protected KMatrices _KMatrix;

	protected KMatrices RConstants;

	protected int[] linearMatrices_full;

	protected int[] keyMatrices_full;

	protected int[] keyMatrices_inv;

	protected int[] linearMatrices_inv;

	protected int[] roundConstants_full;

	protected KMatrices LMatrix_full;

	protected KMatrices LMatrix_inv;

	protected KMatrices KMatrix_full;

	protected KMatrices KMatrix_inv;

	protected KMatrices RConstants_full;

	internal static int[] ReadArray(DataInputStream dIn) {
		int[] rv = new int[dIn.ReadInt()];
		for (int i = 0; i != rv.Length; i++) {
			rv[i] = dIn.ReadInt();
		}
		return rv;
	}

	// Functions to return individual matricies and round constants
	/* Return a pointer to the r-th matrix. The caller must know the dimensions */
	private KMatricesWithPointer GET_MAT(KMatrices m, int r) {
		KMatricesWithPointer mwp = new KMatricesWithPointer(m);
		mwp.SetMatrixPointer(r * mwp.GetSize());
		return mwp;
	}

	/* Return the LowMC linear matrix for this round */
	protected internal virtual KMatricesWithPointer LMatrix(PicnicEngine engine, int round) {
		if (engine.stateSizeBits == 128) {
			return GET_MAT(_LMatrix, round);
		}
		else if (engine.stateSizeBits == 129) {
			return GET_MAT(LMatrix_full, round);
		}
		else if (engine.stateSizeBits == 192) {
			if (engine.numRounds == 4) {
				return GET_MAT(LMatrix_full, round);
			}
			else {
				return GET_MAT(_LMatrix, round);
			}
		}
		else if (engine.stateSizeBits == 255) {
			return GET_MAT(LMatrix_full, round);
		}
		else if (engine.stateSizeBits == 256) {
			return GET_MAT(_LMatrix, round);
		}
		else {
			return null;
		}
	}

	/* Return the LowMC inverse linear layer matrix for this round */
	protected internal virtual KMatricesWithPointer LMatrixInv(PicnicEngine engine, int round) {
		if (engine.stateSizeBits == 129) {
			return GET_MAT(LMatrix_inv, round);
		}
		else if (engine.stateSizeBits == 192 && engine.numRounds == 4) {
			return GET_MAT(LMatrix_inv, round);
		}
		else if (engine.stateSizeBits == 255) {
			return GET_MAT(LMatrix_inv, round);
		}
		else {
			return null;
		}
	}

	/* Return the LowMC key matrix for this round */
	protected internal virtual KMatricesWithPointer KMatrix(PicnicEngine engine, int round) {
		if (engine.stateSizeBits == 128) {
			return GET_MAT(_KMatrix, round);
		}
		else if (engine.stateSizeBits == 129) {
			return GET_MAT(KMatrix_full, round);
		}
		else if (engine.stateSizeBits == 192) {
			if (engine.numRounds == 4) {
				return GET_MAT(KMatrix_full, round);
			}
			else {
				return GET_MAT(_KMatrix, round);
			}
		}
		else if (engine.stateSizeBits == 255) {
			return GET_MAT(KMatrix_full, round);
		}
		else if (engine.stateSizeBits == 256) {
			return GET_MAT(_KMatrix, round);
		}
		else {
			return null;
		}
	}

	/* Return the LowMC inverse key matrix for this round */
	protected internal virtual KMatricesWithPointer KMatrixInv(PicnicEngine engine) {
		int round = 0;
		if (engine.stateSizeBits == 129) {
			return GET_MAT(KMatrix_inv, round);
		}
		else if (engine.stateSizeBits == 192 && engine.numRounds == 4) {
			return GET_MAT(KMatrix_inv, round);
		}
		else if (engine.stateSizeBits == 255) {
			return GET_MAT(KMatrix_inv, round);
		}
		else {
			return null;
		}
	}

	/* Return the LowMC round constant for this round */
	protected internal virtual KMatricesWithPointer RConstant(PicnicEngine engine, int round) {
		if (engine.stateSizeBits == 128) {
			return GET_MAT(RConstants, round);
		}
		else if (engine.stateSizeBits == 129) {
			return GET_MAT(RConstants_full, round);
		}
		else if (engine.stateSizeBits == 192) {
			if (engine.numRounds == 4) {
				return GET_MAT(RConstants_full, round);
			}
			else {
				return GET_MAT(RConstants, round);
			}
		}
		else if (engine.stateSizeBits == 255) {
			return GET_MAT(RConstants_full, round);
		}
		else if (engine.stateSizeBits == 256) {
			return GET_MAT(RConstants, round);
		}
		else {
			return null;
		}
	}
}
