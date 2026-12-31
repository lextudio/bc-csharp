namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using MLKemEngine = Org.BouncyCastle.Crypto.Kems.MLKem.MLKemEngine;

public partial class MLKemPrivateKeyParameters : MLKemKeyParameters, Destroyable {
	public const int Both = 2;

	public const int SeedOnly = 0;

	public const int ExpandedKey = 1;

	internal readonly byte[] s;

	internal readonly byte[] hpk;

	internal readonly byte[] nonce;

	internal readonly byte[] t;

	internal readonly byte[] rho;

	internal readonly byte[] seed;

	private readonly int prefFormat;

	private readonly int hashCode;

	private volatile bool destroyed;

	public MLKemPrivateKeyParameters(MLKemParameters @params, byte[] s, byte[] hpk, byte[] nonce, byte[] t, byte[] rho) : this(@params, s, hpk, nonce, t, rho, null) {
	}

	public MLKemPrivateKeyParameters(MLKemParameters @params, byte[] s, byte[] hpk, byte[] nonce, byte[] t, byte[] rho, byte[] seed) : base(true, @params) {
		// the hash check in validate() sees only the concatenation, so a component boundary in the wrong place must be caught here
		MLKemEngine engine = MLKemEngine.GetInstance(@params);
		CheckLength(s, engine.IndCpaSecretKeyBytes, "s");
		CheckLength(hpk, MLKemEngine.SymBytes, "hpk");
		CheckLength(nonce, MLKemEngine.SymBytes, "nonce");
		CheckLength(t, engine.PolyVecBytes, "t");
		CheckLength(rho, MLKemEngine.SymBytes, "rho");
		if (seed != null) {
			CheckLength(seed, MLKemEngine.SeedBytes, "seed");
		}
		this.s = Arrays.Clone(s);
		this.hpk = Arrays.Clone(hpk);
		this.nonce = Arrays.Clone(nonce);
		this.t = Arrays.Clone(t);
		this.rho = Arrays.Clone(rho);
		this.seed = Arrays.Clone(seed);
		this.prefFormat = Both;
		this.hashCode = MLKemPublicKeyParameters.HashCode(@params, this.rho);
		Validate();
	}

	public MLKemPrivateKeyParameters(MLKemParameters @params, byte[] encoding) : this(@params, encoding, null) {
	}

	public MLKemPrivateKeyParameters(MLKemParameters @params, byte[] encoding, MLKemPublicKeyParameters pubKey) : base(true, @params) {
		MLKemEngine eng = MLKemEngine.GetInstance(@params);
		if (encoding.Length != MLKemEngine.SeedBytes && encoding.Length != eng.IndCpaSecretKeyBytes + eng.IndCpaPublicKeyBytes + 2 * MLKemEngine.SymBytes) {
			throw new System.ArgumentException("'encoding' has invalid length");
		}
		if (encoding.Length == MLKemEngine.SeedBytes) {
			byte[][] keyData = eng.GenerateKemKeyPairInternal(Arrays.CopyOfRange(encoding, 0, MLKemEngine.SymBytes), Arrays.CopyOfRange(encoding, MLKemEngine.SymBytes, encoding.Length));
			this.s = keyData[2];
			this.hpk = keyData[3];
			this.nonce = keyData[4];
			this.t = keyData[0];
			this.rho = keyData[1];
			this.seed = keyData[5];
		}
		else {
			int index = 0;
			this.s = Arrays.CopyOfRange(encoding, 0, eng.IndCpaSecretKeyBytes);
			index += eng.IndCpaSecretKeyBytes;
			this.t = Arrays.CopyOfRange(encoding, index, index + eng.IndCpaPublicKeyBytes - MLKemEngine.SymBytes);
			index += eng.IndCpaPublicKeyBytes - MLKemEngine.SymBytes;
			this.rho = Arrays.CopyOfRange(encoding, index, index + 32);
			index += 32;
			this.hpk = Arrays.CopyOfRange(encoding, index, index + 32);
			index += 32;
			this.nonce = Arrays.CopyOfRange(encoding, index, index + MLKemEngine.SymBytes);
			this.seed = null;
		}
		Validate();
		if (pubKey != null) {
			if (!Arrays.ConstantTimeAreEqual(this.t, pubKey.t) || !Arrays.ConstantTimeAreEqual(this.rho, pubKey.rho)) {
				throw new System.ArgumentException("passed in public key does not match private values");
			}
		}
		this.prefFormat = (seed == null) ? ExpandedKey : Both;
		this.hashCode = MLKemPublicKeyParameters.HashCode(@params, this.rho);
	}

	private MLKemPrivateKeyParameters(MLKemPrivateKeyParameters @params, int preferredFormat) : base(true, @params.Parameters) {
		this.s = Arrays.Clone(@params.s);
		this.t = Arrays.Clone(@params.t);
		this.rho = Arrays.Clone(@params.rho);
		this.hpk = Arrays.Clone(@params.hpk);
		this.nonce = Arrays.Clone(@params.nonce);
		this.seed = Arrays.Clone(@params.seed);
		this.prefFormat = preferredFormat;
		this.hashCode = @params.hashCode;
		Validate();
	}

	private static void CheckLength(byte[] component, int length, string name) {
		if (component.Length != length) {
			throw new System.ArgumentException("'" + name + "' has invalid length");
		}
	}

	private void Validate() {
		MLKemEngine engine = MLKemEngine.GetInstance(Parameters);
		if (!engine.CheckPrivateKey(Encoded)) {
			throw new System.ArgumentException("'encoding' fails hash check");
		}
	}

	/// <remarks>Deprecated. Use <see cref="MLKemPrivateKeyParameters.WithPreferredFormat"/> instead.</remarks>
	public virtual MLKemPrivateKeyParameters GetParametersWithFormat(int format) {
		return WithPreferredFormat((global::Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters.Format)(format));
	}

	/// <summary>
	/// Return a copy of this key with the given preferred encoding format. The copy holds its own copy of the
	/// key material, so destroying either object leaves the other usable.
	/// </summary>
	/// <param name="format">
	/// the preferred format: <see cref="MLKemPrivateKeyParameters.Both"/>, <see cref="MLKemPrivateKeyParameters.SeedOnly"/> or <see cref="MLKemPrivateKeyParameters.ExpandedKey"/>.
	/// </param>
	/// <returns>a new key object with the given preferred format.</returns>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if this key has been destroyed, or a seed format is asked for and there is no seed.
	/// </remarks>
	public virtual MLKemPrivateKeyParameters WithPreferredFormat(global::Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters.Format format) {
		int format_ = ((int)format);
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
		switch (format_) {
		case Both:
		case SeedOnly:
			{
				if (this.seed == null) {
					throw new System.InvalidOperationException("no seed available");
				}
				break;
			}
		case ExpandedKey:
			break;
		default:
			throw new System.ArgumentException("unknown format");
		}
		if (format == PreferredFormat) {
			return this;
		}
		return new MLKemPrivateKeyParameters(this, format_);
	}

	public virtual global::Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters.Format PreferredFormat {
		get {
			return (global::Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters.Format)(prefFormat);
		}
	}

	public virtual byte[] Encoded {
		get {
			return CloneWithCheck(Arrays.Concatenate(new byte[][] { s, t, rho, hpk, nonce }));
		}
	}

	/// <summary>
	/// Compare this key with another, in constant time over the expanded key. A destroyed key is only equal to
	/// itself, and the preferred format and the presence of a seed are not compared.
	/// </summary>
	/// <param name="o">the other object.</param>
	/// <returns>
	/// true if o is an ML-KEM private key with the same parameter set and expanded key, false otherwise.
	/// </returns>
	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is MLKemPrivateKeyParameters) {
			MLKemPrivateKeyParameters other = (MLKemPrivateKeyParameters)o;
			if (destroyed || other.destroyed || Parameters != other.Parameters) {
				return false;
			}
			// non-short-circuit & so the time taken does not depend on which component differs
			return Arrays.ConstantTimeAreEqual(s, other.s) & Arrays.ConstantTimeAreEqual(t, other.t) & Arrays.ConstantTimeAreEqual(rho, other.rho) & Arrays.ConstantTimeAreEqual(hpk, other.hpk) & Arrays.ConstantTimeAreEqual(nonce, other.nonce);
		}
		return false;
	}

	/// <summary>
	/// Return a hash code from the public seed rho, matching the hash code of the corresponding public key. It is
	/// fixed at construction, so it does not change when the key is destroyed.
	/// </summary>
	public override int GetHashCode() {
		return hashCode;
	}

	public virtual byte[] HPK {
		get {
			return CloneWithCheck(hpk);
		}
	}

	public virtual byte[] Nonce {
		get {
			return CloneWithCheck(nonce);
		}
	}

	public virtual byte[] PublicKeyEncoded {
		get {
			return CloneWithCheck(MLKemPublicKeyParameters.GetEncoded(t, rho));
		}
	}

	public virtual MLKemPublicKeyParameters PublicKey {
		get {
			return new MLKemPublicKeyParameters(Parameters, t, rho);
		}
	}

	public virtual byte[] Rho {
		get {
			return CloneWithCheck(rho);
		}
	}

	public virtual byte[] S {
		get {
			return CloneWithCheck(s);
		}
	}

	public virtual byte[] T {
		get {
			return CloneWithCheck(t);
		}
	}

	public virtual byte[] GetSeed() {
		return CloneWithCheck(seed);
	}

	/// <summary>
	/// Zeroize the secret key material held by this object. Objects derived from this one, for example
	/// through <see cref="MLKemPrivateKeyParameters.WithPreferredFormat"/>, hold their own copies and are not affected.
	/// </summary>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				Arrays.Clear(s);
				Arrays.Clear(hpk);
				Arrays.Clear(nonce);
				Arrays.Clear(t);
				Arrays.Clear(rho);
				Arrays.Clear(seed);
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private byte[] CloneWithCheck(byte[] fieldValue) {
		byte[] rv = Arrays.Clone(fieldValue);
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
		return rv;
	}
}
