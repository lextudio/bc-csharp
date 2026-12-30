namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;

internal partial class Reduce {
	internal const int QInv = 12287;

	// -inverse_mod(p,2^18)
	internal const int RLog = 18;

	internal const int RMask = (1 << RLog) - 1;

	internal static short Montgomery(int a) {
		int u = a * QInv;
		u &= RMask;
		u *= Params.Q;
		u += a;
		return (short)(u >>> RLog);
	}

	internal static short Barrett(short a) {
		int t = a & 0xFFFF;
		int u = (t * 5) >>> 16;
		u *= Params.Q;
		return (short)(t - u);
	}
}
