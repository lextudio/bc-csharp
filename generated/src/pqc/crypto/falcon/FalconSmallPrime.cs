namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Org.BouncyCastle.Sharpen;

internal partial class FalconSmallPrime {
	internal int p;

	internal int g;

	internal int s;

	internal FalconSmallPrime(uint p, uint g, uint s) {
		int p_ = unchecked((int)(p));
		int g_ = unchecked((int)(g));
		int s_ = unchecked((int)(s));
		this.p = p_;
		this.g = g_;
		this.s = s_;
	}
}
