namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;

/// <summary>parameters for Key derivation functions for ISO-18033</summary>
public partial class Iso18033KdfParameters : IDerivationParameters {
	internal byte[] seed;

	public Iso18033KdfParameters(byte[] seed) {
		this.seed = seed;
	}

	public virtual byte[] Seed {
		get {
			return seed;
		}
	}
}
