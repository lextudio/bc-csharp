namespace Org.BouncyCastle.Math.EC.Endo;

using Org.BouncyCastle.Sharpen;
using IECPointMap = Org.BouncyCastle.Math.EC.IECPointMap;

public partial interface IECEndomorphism {
	IECPointMap PointMap { get; }

	bool HasEfficientPointMap { get; }
}
