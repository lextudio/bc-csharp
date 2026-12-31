namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;

public partial interface IECPointMap {
	ECPoint Map(ECPoint p);
}

public sealed class ECPointMapLambda(System.Func<ECPoint, ECPoint> body) : IECPointMap {
	public ECPoint Map(ECPoint a0) {
		return body(a0);
	}
}
