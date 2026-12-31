namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;

/// <summary>Multi-check structure for MPC verification</summary>
internal partial class MultChk {
	internal readonly long[] ptShare;

	// GF element (2 longs)
	internal readonly long[][] xShares;

	// [AIMER_L + 1][2] GF elements
	internal readonly long[][] zShares;

	// [AIMER_L + 1][2] GF elements
	public MultChk(AIMerParameters @params) {
		int l = @params.AimerL;
		ptShare = new long[@params.Aim2NumWordsField];
		xShares = Arrays.New<long>(l + 1, @params.Aim2NumWordsField);
		zShares = Arrays.New<long>(l + 1, @params.Aim2NumWordsField);
	}
}
