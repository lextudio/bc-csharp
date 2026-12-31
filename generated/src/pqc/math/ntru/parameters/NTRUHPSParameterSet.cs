namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;
using HpsPolynomial = Org.BouncyCastle.Pqc.Math.Ntru.HpsPolynomial;
using Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Polynomial;

/// <summary>Abstract class for NTRU-HPS parameter classes.</summary>
/// <seealso cref="Ntruhps2048509"/>
/// <seealso cref="Ntruhps2048677"/>
/// <seealso cref="Ntruhps4096821"/>
/// <seealso href="https://ntru.org/f/ntru-20190330.pdf"/>
/// <remarks>
/// The naming convention for the classes is <c>NTRUHPS[q][n]</c>. e.g. <see cref="Ntruhps2048509"/> has n = 509 and q = 2048.
/// </remarks>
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
