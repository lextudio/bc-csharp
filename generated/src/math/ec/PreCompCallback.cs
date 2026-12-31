namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;

public partial interface IPreCompCallback {
	IPreCompInfo Precompute(IPreCompInfo existing);
}

public sealed class IPreCompCallbackLambda(System.Func<IPreCompInfo, IPreCompInfo> body) : IPreCompCallback {
	public IPreCompInfo Precompute(IPreCompInfo a0) {
		return body(a0);
	}
}
