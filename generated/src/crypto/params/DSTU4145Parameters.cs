namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class Dstu4145Parameters : ECDomainParameters {
	private readonly byte[] dke;

	public Dstu4145Parameters(ECDomainParameters ecParameters, byte[] dke) : base(ecParameters.Curve, ecParameters.G, ecParameters.N, ecParameters.H, ecParameters.GetSeed()) {
		this.dke = Arrays.Clone(dke);
	}

	public virtual byte[] Dke {
		get {
			return Arrays.Clone(dke);
		}
	}
}
