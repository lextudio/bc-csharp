namespace Org.BouncyCastle.Math.EC.Endo;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial interface IGlvEndomorphism : IECEndomorphism {
	BigInteger[] DecomposeScalar(BigInteger k);
}
