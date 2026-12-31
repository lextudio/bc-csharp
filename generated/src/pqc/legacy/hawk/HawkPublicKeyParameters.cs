namespace Org.BouncyCastle.Pqc.Legacy.Hawk;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Lightweight public key parameters for Hawk. Wraps the raw encoded public key
/// bytes produced by <see cref="HawkKeyPairGenerator"/> for the parameter set carried
/// on the superclass.
/// </summary>
public partial class HawkPublicKeyParameters : HawkKeyParameters {
	private readonly byte[] pub;

	public HawkPublicKeyParameters(HawkParameters @params, byte[] input, int inOff, int len) : base(false, @params) {
		if (len != @params.PublicKeySize) {
			throw new System.ArgumentException("'len' does not match public key size");
		}
		this.pub = Arrays.CopyOfRange(input, inOff, inOff + len);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(pub);
		}
	}
}
