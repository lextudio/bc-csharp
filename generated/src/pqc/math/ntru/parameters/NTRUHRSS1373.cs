namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;

/*
 * NTRU-HRSS parameter set with n = 1373.
 *
 * @see NTRUHRSSParameterSet
 */
public partial class Ntruhrss1373 : NtruhrssParameterSet {
	public Ntruhrss1373() : base(1373, 14, 32, 32, 32) {
		// Category 5 (local model) - KATs based on 256 bit
	}
}
