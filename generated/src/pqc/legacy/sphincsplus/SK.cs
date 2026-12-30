namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Sharpen;

internal partial class SK {
	internal readonly byte[] seed;

	internal readonly byte[] prf;

	internal SK(byte[] seed, byte[] prf) {
		this.seed = seed;
		this.prf = prf;
	}
}
