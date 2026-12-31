namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// The splitting, the last stage of a chain of (2, 2)-isogenies, from the codomain in theta coordinates back to a
/// product of Montgomery curves: port of <c>src/hd/ref/lvlx/splitting.c</c>.
/// </summary>
/// <remarks>
/// It applies one fixed change of coordinates (x + z, y + t, y - t, x - z), checks that the result is a product theta
/// point, and puts each factor into the Montgomery normal form (<c>EcIsogeny.thetaToMontgomery</c>), which is
/// deterministic.
/// </remarks>
internal sealed partial class HdSplitting {
	private readonly Fp2Field gf;

	private readonly EcIsogeny ecIsog;

	private readonly HdTheta theta;

	internal HdSplitting(Fp2Field gf, EcIsogeny ecIsog, HdTheta theta) {
		this.gf = gf;
		this.ecIsog = ecIsog;
		this.theta = theta;
	}

	/// <summary><c>splitting_change_coord_to_product_theta_struct</c>: P = (x + z, y + t, y - t, x - z).</summary>
	internal void ChangeCoordToProductThetaStruct(ThetaPoint P) {
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		Fp2 t3 = new Fp2();
		Fp2 t4 = new Fp2();
		// t1 = x + z
		gf.Fp2Add(t1, P.x, P.z);
		// t2 = y + t
		gf.Fp2Add(t2, P.y, P.t);
		// t3 = y - t
		gf.Fp2Sub(t3, P.y, P.t);
		// t4 = x - z
		gf.Fp2Sub(t4, P.x, P.z);
		gf.Fp2Copy(P.x, t1);
		gf.Fp2Copy(P.y, t2);
		gf.Fp2Copy(P.z, t3);
		gf.Fp2Copy(P.t, t4);
	}

	/// <summary>
	/// <c>splitting_tensor_product_to_couple_point</c>: for a product theta point P = (x : y : z : t), the couple
	/// res = ((x : z), (x : y)); returns false, leaving res alone, if P is not a product.
	/// </summary>
	internal bool TensorProductToCouplePoint(ThetaCouplePoint res, ThetaPoint P) {
		// Sanity check
		if (!theta.IsProductThetaPoint(P)) {
			return false;
		}
		gf.Fp2Copy(res.P2.x, P.x);
		gf.Fp2Copy(res.P2.z, P.y);
		gf.Fp2Copy(res.P1.x, P.x);
		gf.Fp2Copy(res.P1.z, P.z);
		return true;
	}

	/// <summary>
	/// <c>splitting_check_valid_theta_null_point</c>: whether x != 0, z != 0 and x^4 != z^4 for th = (x : z).
	/// </summary>
	internal bool CheckValidThetaNullPoint(EcPoint th) {
		Fp2 xx = new Fp2();
		Fp2 zz = new Fp2();
		// xx = x^2, zz = z^2
		gf.Fp2Sqr(xx, th.x);
		gf.Fp2Sqr(zz, th.z);
		// xx = x^4, zz = z^4
		gf.Fp2Sqr(xx, xx);
		gf.Fp2Sqr(zz, zz);
		return gf.Fp2IsZero(th.x) == 0 && gf.Fp2IsZero(th.z) == 0 && gf.Fp2IsEqual(xx, zz) == 0;
	}

	/// <summary>
	/// <c>splitting_to_elliptic_product</c>: splits the codomain of dual theta null point dualNullPoint into
	/// E12 = E1 x E2 and the theta points pts[0..numP) into couples P12[0..numP), each curve in normal form and its
	/// points moved by the same isomorphism. index is the chain's mode: <c>HdChain.MODE_BOTH</c> computes both curves,
	/// <c>HdChain.MODE_FIRST</c> only E1, <c>HdChain.MODE_SECOND</c> only E2 and <c>HdChain.MODE_VERIFY</c> E1 after
	/// checking that the null point of E2 is valid too. dualNullPoint and pts are overwritten. Returns false if the
	/// codomain or a point is not a product, or a null point is not valid.
	/// </summary>
	internal bool ToEllipticProduct(ThetaCoupleCurve E12, ThetaCouplePoint[] P12, ThetaPoint dualNullPoint, ThetaPoint[] pts, int numP, int index) {
		ChangeCoordToProductThetaStruct(dualNullPoint);
		// A valid elliptic theta null point has no zero coordinate
		int coordIsZero = gf.Fp2IsZero(dualNullPoint.x) | gf.Fp2IsZero(dualNullPoint.y) | gf.Fp2IsZero(dualNullPoint.z) | gf.Fp2IsZero(dualNullPoint.t);
		if (coordIsZero != 0) {
			return false;
		}
		ThetaCouplePoint th1th2 = new ThetaCouplePoint(gf);
		if (!TensorProductToCouplePoint(th1th2, dualNullPoint)) {
			return false;
		}
		for (int j = 0; j < numP; ++j) {
			ChangeCoordToProductThetaStruct(pts[j]);
			if (!TensorProductToCouplePoint(P12[j], pts[j])) {
				return false;
			}
		}
		EcChangeMatrix M = new EcChangeMatrix();
		// For the verification, the curve is given by th1th2->P1
		// Checking that P1 is valid is done in ec_theta_to_montgomery
		// We still need to check that th1th2->P2 is valid as a sanity verification
		if (index == HdChain.MODE_VERIFY && !CheckValidThetaNullPoint(th1th2.P2)) {
			return false;
		}
		if (index == HdChain.MODE_BOTH || index == HdChain.MODE_FIRST || index == HdChain.MODE_VERIFY) {
			if (!ecIsog.ThetaToMontgomery(E12.E1, M, th1th2.P1)) {
				return false;
			}
			for (int j = 0; j < numP; ++j) {
				ecIsog.ApplyIsomorphism(P12[j].P1, M);
			}
		}
		if (index == HdChain.MODE_BOTH || index == HdChain.MODE_SECOND) {
			if (!ecIsog.ThetaToMontgomery(E12.E2, M, th1th2.P2)) {
				return false;
			}
			for (int j = 0; j < numP; ++j) {
				ecIsog.ApplyIsomorphism(P12[j].P2, M);
			}
		}
		return true;
	}
}
