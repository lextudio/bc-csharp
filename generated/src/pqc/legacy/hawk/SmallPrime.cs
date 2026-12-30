namespace Org.BouncyCastle.Pqc.Legacy.Hawk;

using Org.BouncyCastle.Sharpen;

internal partial class SmallPrime {
	public readonly long p;

	public readonly long p0i;

	public readonly long R2;

	public readonly long g;

	public readonly long ig;

	public readonly long s;

	public SmallPrime(long p, long p0i, long R2, long g, long ig, long s) {
		this.p = p;
		this.p0i = p0i;
		this.R2 = R2;
		this.g = g;
		this.ig = ig;
		this.s = s;
	}
}
