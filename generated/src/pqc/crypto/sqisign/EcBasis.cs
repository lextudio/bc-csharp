namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary><c>ec_basis_t</c>: a basis (P, Q) of a torsion subgroup together with P - Q, all x-only.</summary>
internal sealed partial class EcBasis {
	internal readonly EcPoint P;

	internal readonly EcPoint Q;

	internal readonly EcPoint PmQ;

	/// <summary>Three points at infinity (1 : 0), over the field <c>gf</c>.</summary>
	internal EcBasis(Fp2Field gf) {
		this.P = new EcPoint(gf);
		this.Q = new EcPoint(gf);
		this.PmQ = new EcPoint(gf);
	}

	/// <summary>A new basis with the points of <c>src</c>.</summary>
	private EcBasis(EcBasis src) {
		this.P = EcPoint.CopyOf(src.P);
		this.Q = EcPoint.CopyOf(src.Q);
		this.PmQ = EcPoint.CopyOf(src.PmQ);
	}

	/// <summary><c>ec_copy_basis</c>.</summary>
	internal static void Copy(EcBasis dst, EcBasis src) {
		EcPoint.Copy(dst.P, src.P);
		EcPoint.Copy(dst.Q, src.Q);
		EcPoint.Copy(dst.PmQ, src.PmQ);
	}

	/// <summary>A new basis with the points of <c>src</c>.</summary>
	internal static EcBasis CopyOf(EcBasis src) {
		return new EcBasis(src);
	}

	/// <summary>Zeroes the three points, to clear a secret basis.</summary>
	internal void Clear() {
		P.Clear();
		Q.Clear();
		PmQ.Clear();
	}
}
