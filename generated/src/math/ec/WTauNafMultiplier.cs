namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using AbstractF2mCurve = Org.BouncyCastle.Math.EC.AbstractF2mCurve;
using AbstractF2mPoint = Org.BouncyCastle.Math.EC.AbstractF2mPoint;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Tnaf = Org.BouncyCastle.Math.EC.Tnaf;
using ZTauElement = Org.BouncyCastle.Math.EC.ZTauElement;

/*
 * Class implementing the WTNAF (Window
 * <code>&tau;</code>-adic Non-Adjacent Form) algorithm.
 */
public partial class WTauNafMultiplier : AbstractECMultiplier {
	// TODO Create WTauNafUtil class and move various functionality into it
	internal const string PRECOMP_NAME = "bc_wtnaf";

	/*
	 * Multiplies a {@link org.bouncycastle.math.ec.ECPoint.AbstractF2m ECPoint.AbstractF2m}
	 * by <code>k</code> using the reduced <code>&tau;</code>-adic NAF (RTNAF)
	 * method.
	 * @param point The ECPoint.AbstractF2m to multiply.
	 * @param k The integer by which to multiply <code>k</code>.
	 * @return <code>p</code> multiplied by <code>k</code>.
	 */
	protected override ECPoint MultiplyPositive(ECPoint point, BigInteger k) {
		if (!(point is AbstractF2mPoint)) {
			throw new System.ArgumentException("Only ECPoint.AbstractF2m can be " + "used in WTauNafMultiplier");
		}
		AbstractF2mPoint p = (AbstractF2mPoint)point;
		AbstractF2mCurve curve = (AbstractF2mCurve)p.Curve;
		byte a = Number.ByteValue(curve.A.ToBigInteger());
		byte mu = Tnaf.GetMu((sbyte)a);
		ZTauElement rho = Tnaf.PartModReduction(curve, k, a, mu, unchecked((byte)(10)));
		return MultiplyWTnaf(p, rho, a, mu);
	}

	/*
	 * Multiplies a {@link org.bouncycastle.math.ec.ECPoint.AbstractF2m ECPoint.AbstractF2m}
	 * by an element <code>&lambda;</code> of <code><b>Z</b>[&tau;]</code> using
	 * the <code>&tau;</code>-adic NAF (TNAF) method.
	 * @param p The ECPoint.AbstractF2m to multiply.
	 * @param lambda The element <code>&lambda;</code> of
	 * <code><b>Z</b>[&tau;]</code> of which to compute the
	 * <code>[&tau;]</code>-adic NAF.
	 * @return <code>p</code> multiplied by <code>&lambda;</code>.
	 */
	private AbstractF2mPoint MultiplyWTnaf(AbstractF2mPoint p, ZTauElement lambda, byte a, byte mu) {
		ZTauElement[] alpha = (a == 0) ? Tnaf.alpha0 : Tnaf.alpha1;
		BigInteger tw = Tnaf.GetTw(mu, (sbyte)Tnaf.WIDTH);
		byte[] u = Tnaf.TauAdicWNaf(mu, lambda, (sbyte)Tnaf.WIDTH, tw.IntValue(), alpha);
		return MultiplyFromWTnaf(p, u);
	}

	internal sealed class IPreCompCallback_1 : IPreCompCallback {
		internal IPreCompCallback_1(AbstractF2mPoint val_p, byte val_a) {
			this.val_p = val_p;
			this.val_a = val_a;
		}

		public PreCompInfo Precompute(PreCompInfo existing) {
			if (existing is WTauNafPreCompInfo) {
				return existing;
			}
			WTauNafPreCompInfo result = new WTauNafPreCompInfo();
			result.SetPreComp(Tnaf.GetPreComp(val_p, val_a));
			return result;
		}

		internal readonly AbstractF2mPoint val_p;

		internal readonly byte val_a;
	}

	/*
	 * Multiplies a {@link org.bouncycastle.math.ec.ECPoint.AbstractF2m ECPoint.AbstractF2m}
	 * by an element <code>&lambda;</code> of <code><b>Z</b>[&tau;]</code>
	 * using the window <code>&tau;</code>-adic NAF (TNAF) method, given the
	 * WTNAF of <code>&lambda;</code>.
	 * @param p The ECPoint.AbstractF2m to multiply.
	 * @param u The the WTNAF of <code>&lambda;</code>..
	 * @return <code>&lambda; * p</code>
	 */
	private static AbstractF2mPoint MultiplyFromWTnaf(AbstractF2mPoint p, byte[] u) {
		AbstractF2mCurve curve = (AbstractF2mCurve)p.Curve;
		byte a = Number.ByteValue(curve.A.ToBigInteger());
		WTauNafPreCompInfo preCompInfo = (WTauNafPreCompInfo)curve.Precompute(p, PRECOMP_NAME, new IPreCompCallback_1(p, a));
		AbstractF2mPoint[] pu = preCompInfo.PreComp;
		// TODO Include negations in precomp (optionally) and use from here
		AbstractF2mPoint[] puNeg = new AbstractF2mPoint[pu.Length];
		for (int i = 0; i < pu.Length; ++i) {
			puNeg[i] = (AbstractF2mPoint)pu[i].Negate();
		}
		// q = infinity
		AbstractF2mPoint q = (AbstractF2mPoint)p.Curve.Infinity;
		int tauCount = 0;
		for (int i = u.Length - 1; i >= 0; i--) {
			++tauCount;
			int ui = (sbyte)u[i];
			if (ui != 0) {
				q = q.TauPow(tauCount);
				tauCount = 0;
				ECPoint x = ui > 0 ? pu[ui >>> 1] : puNeg[(-ui) >>> 1];
				q = (AbstractF2mPoint)q.Add(x);
			}
		}
		if (tauCount > 0) {
			q = q.TauPow(tauCount);
		}
		return q;
	}
}
