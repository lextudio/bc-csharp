namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using FrodoKemEngine = Org.BouncyCastle.Crypto.Kems.Frodo.FrodoKemEngine;

public partial class FrodoKemPublicKeyParameters : FrodoKemKeyParameters {
	/// <summary>Length of seedA, the pseudo-random seed at the start of a FrodoKEM public key.</summary>
	private const int SEED_A_BYTES = 16;

	/// <summary>
	/// Hash code for a FrodoKEM key: seedA is pseudo-random, and equal keys share it, so it stands for the whole
	/// key. Shared with <see cref="FrodoKemPrivateKeyParameters"/>, where the public key starts at offset pkOff.
	/// </summary>
	internal static int HashCode(FrodoKemParameters parameters, byte[] key, int pkOff) {
		return 31 * parameters.GetName().GetHashCode() + Arrays.HashCode(key, pkOff, SEED_A_BYTES);
	}

	internal readonly byte[] publicKey;

	private readonly int hashCode;

	public FrodoKemPublicKeyParameters(FrodoKemParameters @params, byte[] publicKey) : base(false, @params) {
		if (publicKey.Length != FrodoKemEngine.GetInstance(@params).PublicKeySize) {
			throw new System.ArgumentException("'publicKey' has invalid length");
		}
		this.publicKey = Arrays.Clone(publicKey);
		this.hashCode = HashCode(@params, this.publicKey, 0);
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is FrodoKemPublicKeyParameters) {
			FrodoKemPublicKeyParameters other = (FrodoKemPublicKeyParameters)o;
			return GetParameters() == other.GetParameters() && Arrays.AreEqual(publicKey, other.publicKey);
		}
		return false;
	}

	public override int GetHashCode() {
		return hashCode;
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(publicKey);
	}
}
