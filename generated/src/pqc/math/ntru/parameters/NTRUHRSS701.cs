namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;

/// <summary>NTRU-HRSS parameter set with n = 701.</summary>
/// <seealso cref="NtruhrssParameterSet"/>
public partial class Ntruhrss701 : NtruhrssParameterSet {
	public Ntruhrss701() : base(701, 13, 32, 32, 32) {
		// Category 3 (local model) - KATs based on 256 bit
	}
}
