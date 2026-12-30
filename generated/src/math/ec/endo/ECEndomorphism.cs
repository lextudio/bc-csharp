namespace Org.BouncyCastle.Math.EC.Endo;

using Org.BouncyCastle.Sharpen;
using ECPointMap = Org.BouncyCastle.Math.EC.ECPointMap;

public partial interface ECEndomorphism {
	ECPointMap PointMap { get; }

	bool HasEfficientPointMap { get; }
}
