namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;

/*
 * Family identifier for BLS signature schemes — currently the BLS12-381
 * pairing-friendly curve from
 * {@code draft-irtf-cfrg-pairing-friendly-curves}.
 */
public partial class BlsParameters {
	public static readonly BlsParameters bls12_381 = new BlsParameters("bls12-381");

	private readonly string name;

	private BlsParameters(string name) {
		this.name = name;
	}

	public virtual string GetName() {
		return name;
	}
}
