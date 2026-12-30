namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code ec_basis_t}: a basis (P, Q) of a torsion subgroup together with P - Q, all x-only.
 */
internal sealed partial class EcBasis {
	internal readonly EcPoint P;

	internal readonly EcPoint Q;

	internal readonly EcPoint PmQ;

	/* Three points at infinity (1 : 0), over the field {@code gf}. */
	internal EcBasis(Fp2Field gf) {
		this.P = new EcPoint(gf);
		this.Q = new EcPoint(gf);
		this.PmQ = new EcPoint(gf);
	}

	/* A new basis with the points of {@code src}. */
	private EcBasis(EcBasis src) {
		this.P = EcPoint.CopyOf(src.P);
		this.Q = EcPoint.CopyOf(src.Q);
		this.PmQ = EcPoint.CopyOf(src.PmQ);
	}

	/* {@code ec_copy_basis}. */
	internal static void Copy(EcBasis dst, EcBasis src) {
		EcPoint.Copy(dst.P, src.P);
		EcPoint.Copy(dst.Q, src.Q);
		EcPoint.Copy(dst.PmQ, src.PmQ);
	}

	/* A new basis with the points of {@code src}. */
	internal static EcBasis CopyOf(EcBasis src) {
		return new EcBasis(src);
	}

	/* Zeroes the three points, to clear a secret basis. */
	internal void Clear() {
		P.Clear();
		Q.Clear();
		PmQ.Clear();
	}
}
