namespace Org.BouncyCastle.Pqc.Crypto.Haetae;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Lightweight public key parameters for HAETAE. Wraps the raw encoded public
 * key bytes produced by {@link HAETAEKeyPairGenerator} for the parameter set
 * carried on the superclass.
 */
public partial class HaetaePublicKeyParameters : HaetaeKeyParameters {
	private readonly byte[] p;

	public HaetaePublicKeyParameters(HaetaeParameters @params, byte[] p) : base(false, @params) {
		if (p.Length != @params.GetPublicKeyBytes()) {
			throw new System.ArgumentException("'p' has invalid length");
		}
		this.p = Arrays.Clone(p);
	}

	public virtual byte[] GetP() {
		return Arrays.Clone(p);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(p);
	}
}
