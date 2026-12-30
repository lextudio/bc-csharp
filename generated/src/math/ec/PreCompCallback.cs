namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;

public partial interface IPreCompCallback {
	PreCompInfo Precompute(PreCompInfo existing);
}

public sealed class IPreCompCallbackLambda(System.Func<PreCompInfo, PreCompInfo> body) : IPreCompCallback {
	public PreCompInfo Precompute(PreCompInfo a0) {
		return body(a0);
	}
}
