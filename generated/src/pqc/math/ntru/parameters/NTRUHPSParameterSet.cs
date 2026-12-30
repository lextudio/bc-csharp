namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;
using HpsPolynomial = Org.BouncyCastle.Pqc.Math.Ntru.HpsPolynomial;
using Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Polynomial;

/*
 * Abstract class for NTRU-HPS parameter classes.
 * <p>
 * The naming convention for the classes is {@code NTRUHPS[q][n]}. e.g. {@link NTRUHPS2048509} has n = 509 and q = 2048.
 *
 * @see NTRUHPS2048509
 * @see NTRUHPS2048677
 * @see NTRUHPS4096821
 * @see <a href="https://ntru.org/f/ntru-20190330.pdf">NTRU specification document</a> section 1.3.2
 */
public abstract partial class NtruhpsParameterSet : NtruParameterSet {
	internal NtruhpsParameterSet(int n, int logQ, int seedBytes, int prfKeyBytes, int sharedKeyBytes) : base(n, logQ, seedBytes, prfKeyBytes, sharedKeyBytes) {
	}

	public override Polynomial CreatePolynomial() {
		return new HpsPolynomial(this);
	}

	public override int SampleFgBytes() {
		return SampleIidBytes() + SampleFixedTypeBytes();
	}

	public override int SampleRmBytes() {
		return SampleIidBytes() + SampleFixedTypeBytes();
	}

	public virtual int Weight() {
		return Q() / 8 - 2;
	}
}
