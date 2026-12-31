namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;
using Hrss1373Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Hrss1373Polynomial;
using HrssPolynomial = Org.BouncyCastle.Pqc.Math.Ntru.HrssPolynomial;
using Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Polynomial;

/// <summary>Abstract class for NTRU-HRSS parameter classes.</summary>
/// <seealso cref="Ntruhrss701"/>
/// <seealso href="https://ntru.org/f/ntru-20190330.pdf"/>
/// <remarks>
/// The naming convention for the classes is <c>NTRUHRSS[n]</c>. e.g. <see cref="Ntruhrss701"/> has n = 701.
/// </remarks>
public abstract partial class NtruhrssParameterSet : NtruParameterSet {
	internal NtruhrssParameterSet(int n, int logQ, int seedBytes, int prfKeyBytes, int sharedKeyBytes) : base(n, logQ, seedBytes, prfKeyBytes, sharedKeyBytes) {
	}

	public override Polynomial CreatePolynomial() {
		return this.N() == 1373 ? new Hrss1373Polynomial(this) : new HrssPolynomial(this);
	}

	public override int SampleFgBytes() {
		return 2 * SampleIidBytes();
	}

	public override int SampleRmBytes() {
		return 2 * SampleIidBytes();
	}
}
