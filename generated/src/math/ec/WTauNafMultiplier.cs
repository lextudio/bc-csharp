namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using AbstractF2mCurve = Org.BouncyCastle.Math.EC.AbstractF2mCurve;
using AbstractF2mPoint = Org.BouncyCastle.Math.EC.AbstractF2mPoint;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Tnaf = Org.BouncyCastle.Math.EC.Tnaf;
using ZTauElement = Org.BouncyCastle.Math.EC.ZTauElement;

/// <summary>
/// Class implementing the WTNAF (Window
/// <c>&amp;tau;</c>-adic Non-Adjacent Form) algorithm.
/// </summary>
public partial class WTauNafMultiplier : AbstractECMultiplier {
	// TODO Create WTauNafUtil class and move various functionality into it
	internal const string PRECOMP_NAME = "bc_wtnaf";

	/// <summary>
	/// Multiplies a <see cref="AbstractF2mPoint">ECPoint.AbstractF2m</see>
	/// by <c>k</c> using the reduced <c>&amp;tau;</c>-adic NAF (RTNAF)
	/// method.
	/// </summary>
	/// <param name="point">The ECPoint.AbstractF2m to multiply.</param>
	/// <param name="k">The integer by which to multiply <c>k</c>.</param>
	/// <returns><c>p</c> multiplied by <c>k</c>.</returns>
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

	/// <summary>
	/// Multiplies a <see cref="AbstractF2mPoint">ECPoint.AbstractF2m</see>
	/// by an element <c>&amp;lambda;</c> of <c>Z[&amp;tau;]</c> using
	/// the <c>&amp;tau;</c>-adic NAF (TNAF) method.
	/// </summary>
	/// <param name="p">The ECPoint.AbstractF2m to multiply.</param>
	/// <param name="lambda">
	/// The element <c>&amp;lambda;</c> of
	/// <c>Z[&amp;tau;]</c> of which to compute the
	/// <c>[&amp;tau;]</c>-adic NAF.
	/// </param>
	/// <returns><c>p</c> multiplied by <c>&amp;lambda;</c>.</returns>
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

		public IPreCompInfo Precompute(IPreCompInfo existing) {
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

	/// <summary>
	/// Multiplies a <see cref="AbstractF2mPoint">ECPoint.AbstractF2m</see>
	/// by an element <c>&amp;lambda;</c> of <c>Z[&amp;tau;]</c>
	/// using the window <c>&amp;tau;</c>-adic NAF (TNAF) method, given the
	/// WTNAF of <c>&amp;lambda;</c>.
	/// </summary>
	/// <param name="p">The ECPoint.AbstractF2m to multiply.</param>
	/// <param name="u">The the WTNAF of <c>&amp;lambda;</c>..</param>
	/// <returns><c>&amp;lambda; * p</c></returns>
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
