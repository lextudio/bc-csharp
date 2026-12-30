namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/*
 * A full-rank lattice of the quaternion algebra: {@code quat_lattice_t}, the columns of {@link #basis} divided by
 * {@link #denom}, in the coordinates (1, i, j, ij).
 */
internal sealed partial class QuatLattice {
	internal readonly Ibz denom;

	internal readonly Ibz[][] basis;

	/* {@code quat_lattice_init}: the zero basis over the denominator 1. */
	internal QuatLattice() {
		this.denom = new Ibz(BigIntegers.One, 2);
		this.basis = Ibz.Mat(4, 4);
	}
}
