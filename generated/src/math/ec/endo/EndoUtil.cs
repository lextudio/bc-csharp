namespace Org.BouncyCastle.Math.EC.Endo;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using IPreCompCallback = Org.BouncyCastle.Math.EC.Multiplier.IPreCompCallback;
using PreCompInfo = Org.BouncyCastle.Math.EC.Multiplier.PreCompInfo;

public abstract partial class EndoUtilities {
	public static readonly string PRECOMP_NAME = "bc_endo";

	public static BigInteger[] DecomposeScalar(ScalarSplitParameters p, BigInteger k) {
		int bits = p.Bits;
		BigInteger b1 = CalculateB(k, p.G1, bits);
		BigInteger b2 = CalculateB(k, p.G2, bits);
		BigInteger a = k.Subtract((b1.Multiply(p.V1A)).Add(b2.Multiply(p.V2A)));
		BigInteger b = (b1.Multiply(p.V1B)).Add(b2.Multiply(p.V2B)).Negate();
		return new BigInteger[] { a, b };
	}

	internal sealed class IPreCompCallback_1 : IPreCompCallback {
		internal IPreCompCallback_1(ECEndomorphism val_endomorphism, ECPoint val_p) {
			this.val_endomorphism = val_endomorphism;
			this.val_p = val_p;
		}

		public PreCompInfo Precompute(PreCompInfo existing) {
			EndoPreCompInfo existingEndo = (existing is EndoPreCompInfo) ? (EndoPreCompInfo)existing : null;
			if (CheckExisting(existingEndo, val_endomorphism)) {
				return existingEndo;
			}
			ECPoint mappedPoint = val_endomorphism.PointMap.Map(val_p);
			EndoPreCompInfo result = new EndoPreCompInfo();
			result.SetEndomorphism(val_endomorphism);
			result.SetMappedPoint(mappedPoint);
			return result;
		}

		internal bool CheckExisting(EndoPreCompInfo existingEndo, ECEndomorphism endomorphism) {
			return null != existingEndo && existingEndo.Endomorphism == endomorphism && existingEndo.MappedPoint != null;
		}

		internal readonly ECEndomorphism val_endomorphism;

		internal readonly ECPoint val_p;
	}

	public static ECPoint MapPoint(ECEndomorphism endomorphism, ECPoint p) {
		ECCurve c = p.Curve;
		EndoPreCompInfo precomp = (EndoPreCompInfo)c.Precompute(p, PRECOMP_NAME, new IPreCompCallback_1(endomorphism, p));
		return precomp.MappedPoint;
	}

	private static BigInteger CalculateB(BigInteger k, BigInteger g, int t) {
		bool negative = (g.Signum() < 0);
		BigInteger b = k.Multiply(g.Abs());
		bool extra = b.TestBit(t - 1);
		b = b.ShiftRight(t);
		if (extra) {
			b = b.Add(IECConstants.ONE);
		}
		return negative ? b.Negate() : b;
	}
}
