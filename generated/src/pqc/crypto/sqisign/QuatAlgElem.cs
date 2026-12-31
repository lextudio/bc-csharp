namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>
/// An element of the quaternion algebra B(-1, -p): <c>quat_alg_elem_t</c>, coordinates on the basis (1, i, j, ij)
/// over a common denominator, not necessarily reduced.
/// </summary>
internal sealed partial class QuatAlgElem {
	internal readonly Ibz denom;

	internal readonly Ibz[] coord;

	/// <summary><c>quat_alg_elem_init</c>: 0 over the denominator 1.</summary>
	internal QuatAlgElem() {
		this.denom = new Ibz(BigIntegers.One, 2);
		this.coord = Ibz.Vec(4);
	}

	public override string ToString() {
		return denom + " " + coord[0] + " " + coord[1] + " " + coord[2] + " " + coord[3];
	}
}
