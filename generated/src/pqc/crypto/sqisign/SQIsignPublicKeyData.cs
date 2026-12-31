namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>public_key_t</c>: the public curve E_pk, as (A : 1) once decoded, and the hint of its canonical basis of the
/// 2^(lambda + 2)-torsion.
/// </summary>
internal sealed partial class SQIsignPublicKeyData {
	internal readonly EcCurve curve;

	/// <summary><c>hint_pk</c>, a byte value.</summary>
	internal int hintPk;

	/// <summary>The curve as <c>EcCurve.EcCurve(Fp2Field)</c> initialises it, and hint 0.</summary>
	internal SQIsignPublicKeyData(Fp2Field gf) {
		this.curve = new EcCurve(gf);
	}
}
