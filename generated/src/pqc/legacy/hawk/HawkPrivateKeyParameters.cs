namespace Org.BouncyCastle.Pqc.Legacy.Hawk;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Lightweight private key parameters for Hawk. Wraps the raw encoded private
/// key bytes produced by <see cref="HawkKeyPairGenerator"/> for the parameter set
/// carried on the superclass.
/// </summary>
public partial class HawkPrivateKeyParameters : HawkKeyParameters {
	private readonly byte[] priv;

	public HawkPrivateKeyParameters(HawkParameters @params, byte[] input, int inOff, int len) : base(true, @params) {
		if (len != @params.PrivateKeySize) {
			throw new System.ArgumentException("'len' does not match private key size");
		}
		this.priv = Arrays.CopyOfRange(input, inOff, inOff + len);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(priv);
		}
	}
}
