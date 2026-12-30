namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/*
 * An element of the quaternion algebra B(-1, -p): {@code quat_alg_elem_t}, coordinates on the basis (1, i, j, ij)
 * over a common denominator, not necessarily reduced.
 */
internal sealed partial class QuatAlgElem {
	internal readonly Ibz denom;

	internal readonly Ibz[] coord;

	/* {@code quat_alg_elem_init}: 0 over the denominator 1. */
	internal QuatAlgElem() {
		this.denom = new Ibz(BigIntegers.One, 2);
		this.coord = Ibz.Vec(4);
	}

	public override string ToString() {
		return denom + " " + coord[0] + " " + coord[1] + " " + coord[2] + " " + coord[3];
	}
}
