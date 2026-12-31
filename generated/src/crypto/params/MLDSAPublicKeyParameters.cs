namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using MLDsaEngine = Org.BouncyCastle.Crypto.Signers.MLDsa.MLDsaEngine;

public partial class MLDsaPublicKeyParameters : MLDsaKeyParameters {
	internal static byte[] GetEncoded(byte[] rho, byte[] t1) {
		return Arrays.Concatenate(rho, t1);
	}

	/// <summary>
	/// Hash code for an ML-DSA key: rho is a uniformly random seed, and equal keys share it, so it stands for the
	/// whole key. Shared with <see cref="MLDsaPrivateKeyParameters"/> so a key pair hashes alike.
	/// </summary>
	internal static int HashCode(MLDsaParameters parameters, byte[] rho) {
		return 31 * parameters.Name.GetHashCode() + Arrays.HashCode(rho);
	}

	internal readonly byte[] rho;

	internal readonly byte[] t1;

	private readonly int hashCode;

	public MLDsaPublicKeyParameters(MLDsaParameters @params, byte[] encoding) : base(false, @params) {
		MLDsaEngine engine = MLDsaEngine.GetInstance(@params, null);
		if (encoding.Length != MLDsaEngine.SeedBytes + engine.GetDilithiumK() * MLDsaEngine.DilithiumPolyT1PackedBytes) {
			throw new System.ArgumentException("'encoding' has invalid length");
		}
		this.rho = Arrays.CopyOfRange(encoding, 0, MLDsaEngine.SeedBytes);
		this.t1 = Arrays.CopyOfRange(encoding, MLDsaEngine.SeedBytes, encoding.Length);
		this.hashCode = HashCode(@params, this.rho);
	}

	public MLDsaPublicKeyParameters(MLDsaParameters @params, byte[] rho, byte[] t1) : base(false, @params) {
		if (rho == null) {
			throw new System.ArgumentNullException(null, "rho cannot be null");
		}
		if (t1 == null) {
			throw new System.ArgumentNullException(null, "t1 cannot be null");
		}
		MLDsaEngine engine = MLDsaEngine.GetInstance(@params, null);
		if (rho.Length != MLDsaEngine.SeedBytes) {
			throw new System.ArgumentException("'rho' has invalid length");
		}
		if (t1.Length != engine.GetDilithiumK() * MLDsaEngine.DilithiumPolyT1PackedBytes) {
			throw new System.ArgumentException("'t1' has invalid length");
		}
		this.rho = Arrays.Clone(rho);
		this.t1 = Arrays.Clone(t1);
		this.hashCode = HashCode(@params, this.rho);
	}

	public virtual byte[] Encoded {
		get {
			return GetEncoded(rho, t1);
		}
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is MLDsaPublicKeyParameters) {
			MLDsaPublicKeyParameters other = (MLDsaPublicKeyParameters)o;
			return Parameters == other.Parameters && Arrays.AreEqual(rho, other.rho) && Arrays.AreEqual(t1, other.t1);
		}
		return false;
	}

	public override int GetHashCode() {
		return hashCode;
	}

	public virtual byte[] Rho {
		get {
			return Arrays.Clone(rho);
		}
	}

	public virtual byte[] T1 {
		get {
			return Arrays.Clone(t1);
		}
	}
}
