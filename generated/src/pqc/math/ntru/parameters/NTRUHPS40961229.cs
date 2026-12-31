namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;
using Hps4096Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Hps4096Polynomial;
using Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Polynomial;

/// <summary>NTRU-HPS parameter set with n = 1229 and q = 4096.</summary>
/// <seealso cref="NtruhpsParameterSet"/>
public partial class Ntruhps40961229 : NtruhpsParameterSet {
	public Ntruhps40961229() : base(1229, 12, 32, 32, 32) {
		// Category 5 (local model)
	}

	public override Polynomial CreatePolynomial() {
		return new Hps4096Polynomial(this);
	}
}
