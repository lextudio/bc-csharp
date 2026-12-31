namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;

/// <summary>NTRU-HPS parameter set with n = 509 and q = 2048.</summary>
/// <seealso cref="NtruhpsParameterSet"/>
public partial class Ntruhps2048509 : NtruhpsParameterSet {
	public Ntruhps2048509() : base(509, 11, 32, 32, 32) {
		// category 1 (local model)
	}
}
