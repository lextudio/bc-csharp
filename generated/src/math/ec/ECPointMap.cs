namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;

public partial interface ECPointMap {
	ECPoint Map(ECPoint p);
}

public sealed class ECPointMapLambda(System.Func<ECPoint, ECPoint> body) : ECPointMap {
	public ECPoint Map(ECPoint a0) {
		return body(a0);
	}
}
