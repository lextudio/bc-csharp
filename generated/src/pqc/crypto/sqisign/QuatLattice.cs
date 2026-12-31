namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>
/// A full-rank lattice of the quaternion algebra: <c>quat_lattice_t</c>, the columns of <c>basis</c> divided by
/// <c>denom</c>, in the coordinates (1, i, j, ij).
/// </summary>
internal sealed partial class QuatLattice {
	internal readonly Ibz denom;

	internal readonly Ibz[][] basis;

	/// <summary><c>quat_lattice_init</c>: the zero basis over the denominator 1.</summary>
	internal QuatLattice() {
		this.denom = new Ibz(BigIntegers.One, 2);
		this.basis = Ibz.Mat(4, 4);
	}
}
