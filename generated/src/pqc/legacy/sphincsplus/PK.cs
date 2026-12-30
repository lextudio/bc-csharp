namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;

public partial class PK {
	internal readonly byte[] seed;

	internal readonly byte[] root;

	internal PK(byte[] seed, byte[] root) {
		this.seed = seed;
		this.root = root;
	}
}
