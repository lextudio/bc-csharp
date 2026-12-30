namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;

/*
 * Multi-check structure for MPC verification
 */
internal partial class MultChk {
	internal readonly long[] ptShare;

	// GF element (2 longs)
	internal readonly long[][] xShares;

	// [AIMER_L + 1][2] GF elements
	internal readonly long[][] zShares;

	// [AIMER_L + 1][2] GF elements
	public MultChk(AIMerParameters @params) {
		int l = @params.GetAimerL();
		ptShare = new long[@params.GetAim2NumWordsField()];
		xShares = Arrays.New<long>(l + 1, @params.GetAim2NumWordsField());
		zShares = Arrays.New<long>(l + 1, @params.GetAim2NumWordsField());
	}
}
