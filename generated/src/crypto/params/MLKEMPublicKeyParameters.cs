namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using MLKemEngine = Org.BouncyCastle.Crypto.Kems.MLKem.MLKemEngine;

public partial class MLKemPublicKeyParameters : MLKemKeyParameters {
	internal static byte[] GetEncoded(byte[] t, byte[] rho) {
		return Arrays.Concatenate(t, rho);
	}

	/// <summary>
	/// Hash code for an ML-KEM key: rho is a uniformly random seed, and equal keys share it, so it stands for the
	/// whole key. Shared with <see cref="MLKemPrivateKeyParameters"/> so a key pair hashes alike.
	/// </summary>
	internal static int HashCode(MLKemParameters parameters, byte[] rho) {
		return 31 * parameters.Name.GetHashCode() + Arrays.HashCode(rho);
	}

	internal readonly byte[] t;

	internal readonly byte[] rho;

	private readonly int hashCode;

	public MLKemPublicKeyParameters(MLKemParameters @params, byte[] t, byte[] rho) : base(false, @params) {
		MLKemEngine engine = MLKemEngine.GetInstance(@params);
		if (t.Length != engine.PolyVecBytes) {
			throw new System.ArgumentException("'t' has invalid length");
		}
		if (rho.Length != MLKemEngine.SymBytes) {
			throw new System.ArgumentException("'rho' has invalid length");
		}
		this.t = Arrays.Clone(t);
		this.rho = Arrays.Clone(rho);
		if (!engine.CheckModulus(this.t)) {
			throw new System.ArgumentException("Modulus check failed for ML-KEM public key");
		}
		this.hashCode = HashCode(@params, this.rho);
	}

	public MLKemPublicKeyParameters(MLKemParameters @params, byte[] encoding) : base(false, @params) {
		MLKemEngine engine = MLKemEngine.GetInstance(@params);
		if (encoding.Length != engine.IndCpaPublicKeyBytes) {
			throw new System.ArgumentException("'encoding' has invalid length");
		}
		this.t = Arrays.CopyOfRange(encoding, 0, encoding.Length - MLKemEngine.SymBytes);
		this.rho = Arrays.CopyOfRange(encoding, encoding.Length - MLKemEngine.SymBytes, encoding.Length);
		if (!engine.CheckModulus(this.t)) {
			throw new System.ArgumentException("Modulus check failed for ML-KEM public key");
		}
		this.hashCode = HashCode(@params, this.rho);
	}

	public virtual byte[] Encoded {
		get {
			return GetEncoded(t, rho);
		}
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is MLKemPublicKeyParameters) {
			MLKemPublicKeyParameters other = (MLKemPublicKeyParameters)o;
			return Parameters == other.Parameters && Arrays.AreEqual(rho, other.rho) && Arrays.AreEqual(t, other.t);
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

	public virtual byte[] T {
		get {
			return Arrays.Clone(t);
		}
	}
}
