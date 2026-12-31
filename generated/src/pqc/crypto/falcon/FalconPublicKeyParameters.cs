namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class FalconPublicKeyParameters : FalconKeyParameters {
	/// <summary>How much of the encoded public polynomial goes into the hash code.</summary>
	private const int HASH_BYTES = 32;

	/// <summary>
	/// Hash code for a Falcon key: h is pseudo-random, so a prefix of its encoding stands for the whole key. Shared
	/// with <see cref="FalconPrivateKeyParameters"/> so a key pair hashes alike.
	/// </summary>
	internal static int HashCode(FalconParameters parameters, byte[] H) {
		return 31 * parameters.Name.GetHashCode() + Arrays.HashCode(H, 0, JavaMath.Min(HASH_BYTES, H.Length));
	}

	private readonly byte[] H;

	private readonly int hashCode;

	public FalconPublicKeyParameters(FalconParameters parameters, byte[] H) : base(false, parameters) {
		// H carries the modq-encoded public polynomial (the leading header byte
		// is stripped by the decoder), so its length is fixed per degree.
		if (H.Length != 14 * (1 << parameters.LogN) / 8) {
			throw new System.ArgumentException("'H' has invalid length");
		}
		this.H = Arrays.Clone(H);
		this.hashCode = HashCode(parameters, this.H);
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is FalconPublicKeyParameters) {
			FalconPublicKeyParameters other = (FalconPublicKeyParameters)o;
			return Parameters == other.Parameters && Arrays.AreEqual(H, other.H);
		}
		return false;
	}

	public override int GetHashCode() {
		return hashCode;
	}

	public virtual byte[] GetH() {
		return Arrays.Clone(H);
	}
}
