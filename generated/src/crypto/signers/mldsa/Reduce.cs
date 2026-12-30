namespace Org.BouncyCastle.Crypto.Signers.MLDsa;

using Org.BouncyCastle.Sharpen;

internal partial class Reduce {
	internal static int MontgomeryReduce(long a) {
		int t;
		t = (int)a * MLDsaEngine.DilithiumQinv;
		// the low 32 bits of a * qinv; no 64-bit multiply needed
		t = (int)((a - ((long)t) * MLDsaEngine.DilithiumQ) >>> 32);
		// System.out.printf("%d, ", t);
		return t;
	}

	internal static int Reduce32(int a) {
		int t;
		t = (a + (1 << 22)) >> 23;
		t = a - t * MLDsaEngine.DilithiumQ;
		return t;
	}

	internal static int ConditionalAddQ(int a) {
		a += (a >> 31) & MLDsaEngine.DilithiumQ;
		return a;
	}
}
