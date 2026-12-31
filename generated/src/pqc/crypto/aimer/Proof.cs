namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;

/// <summary>Proof structure for AIMER signature scheme</summary>
internal partial class Proof {
	internal readonly byte[][] revealPath;

	// [AIMER_LOGN][AIMER_SEED_SIZE]
	internal readonly byte[] missingCommitment;

	// [AIMER_COMMIT_SIZE]
	internal readonly byte[] deltaPtBytes;

	// [AIM2_NUM_BYTES_FIELD]
	internal readonly byte[][] deltaTsBytes;

	// [AIMER_L][AIM2_NUM_BYTES_FIELD]
	internal readonly byte[] deltaCBytes;

	// [AIM2_NUM_BYTES_FIELD]
	internal readonly byte[] missingAlphaShareBytes;

	// [AIM2_NUM_BYTES_FIELD]
	public Proof(AIMerParameters @params) {
		int fieldBytes = @params.Aim2NumBytesField;
		int L = @params.AimerL;
		// Initialize arrays
		this.revealPath = null;
		//new byte[logN][seedSize];
		this.missingCommitment = null;
		//new byte[commitSize];
		this.deltaPtBytes = new byte[fieldBytes];
		this.deltaTsBytes = Arrays.New<byte>(L, fieldBytes);
		this.deltaCBytes = new byte[fieldBytes];
		this.missingAlphaShareBytes = null;
		//new byte[fieldBytes];
	}

	/// <summary>Constructor that reads proof data from a signature byte array</summary>
	/// <param name="params">AIMER parameters</param>
	/// <param name="sig">Signature byte array</param>
	/// <param name="sigOff">Offset in the signature array where proof data starts</param>
	public Proof(AIMerParameters @params, byte[] sig, int sigOff) {
		// Calculate sizes from parameters
		int logN = @params.AimerLogN;
		int seedSize = @params.AimerSeedSize;
		int commitSize = @params.AimerCommitSize;
		int fieldBytes = @params.Aim2NumBytesField;
		int L = @params.AimerL;
		// Initialize arrays
		this.revealPath = Arrays.New<byte>(logN, seedSize);
		this.missingCommitment = new byte[commitSize];
		this.deltaPtBytes = new byte[fieldBytes];
		this.deltaTsBytes = Arrays.New<byte>(L, fieldBytes);
		this.deltaCBytes = new byte[fieldBytes];
		this.missingAlphaShareBytes = new byte[fieldBytes];
		// Copy data from signature array
		int offset = sigOff;
		// 1. Copy reveal_path: AIMER_LOGN * AIMER_SEED_SIZE bytes
		for (int i = 0; i < logN; i++) {
			JavaSystem.Arraycopy(sig, offset, revealPath[i], 0, seedSize);
			offset += seedSize;
		}
		// 2. Copy missing_commitment: AIMER_COMMIT_SIZE bytes
		JavaSystem.Arraycopy(sig, offset, missingCommitment, 0, commitSize);
		offset += commitSize;
		// 3. Copy delta_pt_bytes: AIM2_NUM_BYTES_FIELD bytes
		JavaSystem.Arraycopy(sig, offset, deltaPtBytes, 0, fieldBytes);
		offset += fieldBytes;
		// 4. Copy delta_ts_bytes: AIMER_L * AIM2_NUM_BYTES_FIELD bytes
		for (int i = 0; i < L; i++) {
			JavaSystem.Arraycopy(sig, offset, deltaTsBytes[i], 0, fieldBytes);
			offset += fieldBytes;
		}
		// 5. Copy delta_c_bytes: AIM2_NUM_BYTES_FIELD bytes
		JavaSystem.Arraycopy(sig, offset, deltaCBytes, 0, fieldBytes);
		offset += fieldBytes;
		// 6. Copy missing_alpha_share_bytes: AIM2_NUM_BYTES_FIELD bytes
		JavaSystem.Arraycopy(sig, offset, missingAlphaShareBytes, 0, fieldBytes);
	}

	// Static method to calculate proof size for given parameters
	public static int GetByteSize(AIMerParameters @params) {
		return @params.AimerLogN * @params.AimerSeedSize + @params.AimerCommitSize + @params.Aim2NumBytesField * (3 + @params.AimerL);
		// 3 = deltaPt + deltaC + missingAlphaShare
	}
}
