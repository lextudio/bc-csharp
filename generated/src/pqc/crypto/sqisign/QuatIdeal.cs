namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * A left ideal of the maximal order O0 in inert form: {@code quat_ideal_t}, the triple (x, y, N) of an ideal of norm N
 * whose basis over the denominator 2 is
 * <pre>
 * 2N  0   2x       2(N - y) - 1
 * 0   2N  2y + 1   2x
 * 0   0   1        0
 * 0   0   0        1
 * </pre>
 */
internal sealed partial class QuatIdeal {
	internal readonly Ibz x;

	internal readonly Ibz y;

	internal readonly Ibz norm;

	/* {@code quat_ideal_init}. */
	internal QuatIdeal() {
		this.x = new Ibz();
		this.y = new Ibz();
		this.norm = new Ibz();
	}

	public override string ToString() {
		return norm + " " + x + " " + y;
	}
}
