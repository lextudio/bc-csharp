namespace Org.BouncyCastle.Math.EC.Endo;

using Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial interface GlvEndomorphism : ECEndomorphism {
	BigInteger[] DecomposeScalar(BigInteger k);
}
