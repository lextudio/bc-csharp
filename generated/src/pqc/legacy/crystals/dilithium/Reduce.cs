namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;

internal partial class Reduce {
	internal static int MontgomeryReduce(long a) {
		int t;
		t = (int)(a * DilithiumEngine.DilithiumQinv);
		t = (int)((a - ((long)t) * DilithiumEngine.DilithiumQ) >>> 32);
		// System.out.printf("%d, ", t);
		return t;
	}

	internal static int Reduce32(int a) {
		int t;
		t = (a + (1 << 22)) >> 23;
		t = a - t * DilithiumEngine.DilithiumQ;
		return t;
	}

	internal static int ConditionalAddQ(int a) {
		a += (a >> 31) & DilithiumEngine.DilithiumQ;
		return a;
	}
}
