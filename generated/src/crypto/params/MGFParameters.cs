namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;

/// <summary>parameters for mask derivation functions.</summary>
public partial class MgfParameters : IDerivationParameters {
	internal byte[] seed;

	public MgfParameters(byte[] seed) : this(seed, 0, seed.Length) {
	}

	public MgfParameters(byte[] seed, int off, int len) {
		this.seed = new byte[len];
		JavaSystem.Arraycopy(seed, off, this.seed, 0, len);
	}

	public virtual byte[] Seed {
		get {
			return seed;
		}
	}
}
