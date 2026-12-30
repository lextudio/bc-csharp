namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;

/*
 * NTRU-HPS parameter set with n = 677 and q = 2048.
 *
 * @see NTRUHPSParameterSet
 */
public partial class Ntruhps2048677 : NtruhpsParameterSet {
	public Ntruhps2048677() : base(677, 11, 32, 32, 32) {
		// Category 3 (local model) - KATs based on 256 bit
	}
}
