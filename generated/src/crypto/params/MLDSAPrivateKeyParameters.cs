namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using MLDsaEngine = Org.BouncyCastle.Crypto.Signers.MLDsa.MLDsaEngine;

public partial class MLDsaPrivateKeyParameters : MLDsaKeyParameters, Destroyable {
	public const int Both = 2;

	public const int SeedOnly = 0;

	public const int ExpandedKey = 1;

	internal readonly byte[] rho;

	internal readonly byte[] k;

	internal readonly byte[] tr;

	internal readonly byte[] s1;

	internal readonly byte[] s2;

	internal readonly byte[] t0;

	private readonly byte[] t1;

	private readonly byte[] seed;

	private readonly int prefFormat;

	private readonly int hashCode;

	private volatile bool destroyed;

	public MLDsaPrivateKeyParameters(MLDsaParameters @params, byte[] encoding) : this(@params, encoding, null) {
	}

	public MLDsaPrivateKeyParameters(MLDsaParameters @params, byte[] rho, byte[] K, byte[] tr, byte[] s1, byte[] s2, byte[] t0, byte[] t1) : this(@params, rho, K, tr, s1, s2, t0, t1, null) {
	}

	public MLDsaPrivateKeyParameters(MLDsaParameters @params, byte[] rho, byte[] K, byte[] tr, byte[] s1, byte[] s2, byte[] t0, byte[] t1, byte[] seed) : base(true, @params) {
		MLDsaEngine eng = MLDsaEngine.GetInstance(@params, null);
		CheckLength(rho, MLDsaEngine.SeedBytes, "rho");
		CheckLength(K, MLDsaEngine.SeedBytes, "K");
		CheckLength(tr, MLDsaEngine.TrBytes, "tr");
		CheckLength(s1, eng.GetDilithiumL() * eng.GetDilithiumPolyEtaPackedBytes(), "s1");
		CheckLength(s2, eng.GetDilithiumK() * eng.GetDilithiumPolyEtaPackedBytes(), "s2");
		CheckLength(t0, eng.GetDilithiumK() * MLDsaEngine.DilithiumPolyT0PackedBytes, "t0");
		if (t1 != null) {
			CheckLength(t1, eng.GetDilithiumK() * MLDsaEngine.DilithiumPolyT1PackedBytes, "t1");
		}
		if (seed != null) {
			CheckLength(seed, MLDsaEngine.SeedBytes, "seed");
		}
		this.rho = Arrays.Clone(rho);
		this.k = Arrays.Clone(K);
		this.tr = Arrays.Clone(tr);
		this.s1 = Arrays.Clone(s1);
		this.s2 = Arrays.Clone(s2);
		this.t0 = Arrays.Clone(t0);
		this.t1 = Arrays.Clone(t1);
		this.seed = Arrays.Clone(seed);
		this.prefFormat = (seed != null) ? Both : ExpandedKey;
		this.hashCode = MLDsaPublicKeyParameters.HashCode(@params, this.rho);
	}

	public MLDsaPrivateKeyParameters(MLDsaParameters @params, byte[] encoding, MLDsaPublicKeyParameters pubKey) : base(true, @params) {
		MLDsaEngine eng = MLDsaEngine.GetInstance(@params, null);
		int expandedKeyLength = 2 * MLDsaEngine.SeedBytes + MLDsaEngine.TrBytes + (eng.GetDilithiumL() + eng.GetDilithiumK()) * eng.GetDilithiumPolyEtaPackedBytes() + eng.GetDilithiumK() * MLDsaEngine.DilithiumPolyT0PackedBytes;
		if (encoding.Length != MLDsaEngine.SeedBytes && encoding.Length != expandedKeyLength) {
			throw new System.ArgumentException("'encoding' has invalid length");
		}
		if (encoding.Length == MLDsaEngine.SeedBytes) {
			byte[][] keyDetails = eng.GenerateKeyPairInternal(encoding);
			this.rho = keyDetails[0];
			this.k = keyDetails[1];
			this.tr = keyDetails[2];
			this.s1 = keyDetails[3];
			this.s2 = keyDetails[4];
			this.t0 = keyDetails[5];
			this.t1 = keyDetails[6];
			this.seed = keyDetails[7];
		}
		else {
			int index = 0;
			this.rho = Arrays.CopyOfRange(encoding, 0, MLDsaEngine.SeedBytes);
			index += MLDsaEngine.SeedBytes;
			this.k = Arrays.CopyOfRange(encoding, index, index + MLDsaEngine.SeedBytes);
			index += MLDsaEngine.SeedBytes;
			this.tr = Arrays.CopyOfRange(encoding, index, index + MLDsaEngine.TrBytes);
			index += MLDsaEngine.TrBytes;
			int delta = eng.GetDilithiumL() * eng.GetDilithiumPolyEtaPackedBytes();
			this.s1 = Arrays.CopyOfRange(encoding, index, index + delta);
			index += delta;
			delta = eng.GetDilithiumK() * eng.GetDilithiumPolyEtaPackedBytes();
			this.s2 = Arrays.CopyOfRange(encoding, index, index + delta);
			index += delta;
			delta = eng.GetDilithiumK() * MLDsaEngine.DilithiumPolyT0PackedBytes;
			this.t0 = Arrays.CopyOfRange(encoding, index, index + delta);
			index += delta;
			this.t1 = eng.DeriveT1(rho, k, tr, s1, s2, t0);
			this.seed = null;
			// FIPS 204 Algorithm 6: tr is H(pk), so an expanded key whose tr does not match its rho and t1 cannot sign
			if (!Arrays.ConstantTimeAreEqual(this.tr, eng.DeriveTr(this.rho, this.t1))) {
				throw new System.ArgumentException("'encoding' has inconsistent tr");
			}
		}
		if (pubKey != null) {
			if (!Arrays.ConstantTimeAreEqual(this.t1, pubKey.GetT1()) || !Arrays.ConstantTimeAreEqual(this.rho, pubKey.GetRho())) {
				throw new System.ArgumentException("passed in public key does not match private values");
			}
		}
		this.prefFormat = (seed != null) ? Both : ExpandedKey;
		this.hashCode = MLDsaPublicKeyParameters.HashCode(@params, this.rho);
	}

	private MLDsaPrivateKeyParameters(MLDsaPrivateKeyParameters @params, int preferredFormat) : base(true, @params.Parameters) {
		this.rho = Arrays.Clone(@params.rho);
		this.k = Arrays.Clone(@params.k);
		this.tr = Arrays.Clone(@params.tr);
		this.s1 = Arrays.Clone(@params.s1);
		this.s2 = Arrays.Clone(@params.s2);
		this.t0 = Arrays.Clone(@params.t0);
		this.t1 = Arrays.Clone(@params.t1);
		this.seed = Arrays.Clone(@params.seed);
		this.prefFormat = preferredFormat;
		this.hashCode = @params.hashCode;
	}

	/// <remarks>Deprecated. Use <see cref="MLDsaPrivateKeyParameters.WithPreferredFormat"/> instead.</remarks>
	public virtual MLDsaPrivateKeyParameters GetParametersWithFormat(int format) {
		return WithPreferredFormat((global::Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters.Format)(format));
	}

	/// <summary>
	/// Return a copy of this key with the given preferred encoding format. The copy holds its own copy of the
	/// key material, so destroying either object leaves the other usable.
	/// </summary>
	/// <param name="format">
	/// the preferred format: <see cref="MLDsaPrivateKeyParameters.Both"/>, <see cref="MLDsaPrivateKeyParameters.SeedOnly"/> or <see cref="MLDsaPrivateKeyParameters.ExpandedKey"/>.
	/// </param>
	/// <returns>a new key object with the given preferred format.</returns>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if this key has been destroyed, or a seed format is asked for and there is no seed.
	/// </remarks>
	public virtual MLDsaPrivateKeyParameters WithPreferredFormat(global::Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters.Format format) {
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
		return new MLDsaPrivateKeyParameters(this, format_);
	}

	public virtual global::Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters.Format PreferredFormat {
		get {
			return (global::Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters.Format)(prefFormat);
		}
	}

	public virtual byte[] GetEncoded() {
		return CloneWithCheck(Arrays.Concatenate(new byte[][] { rho, k, tr, s1, s2, t0 }));
	}

	/// <summary>
	/// Compare this key with another, in constant time over the expanded key. A destroyed key is only equal to
	/// itself, and the preferred format and the presence of a seed are not compared.
	/// </summary>
	/// <param name="o">the other object.</param>
	/// <returns>
	/// true if o is an ML-DSA private key with the same parameter set and expanded key, false otherwise.
	/// </returns>
	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is MLDsaPrivateKeyParameters) {
			MLDsaPrivateKeyParameters other = (MLDsaPrivateKeyParameters)o;
			if (destroyed || other.destroyed || Parameters != other.Parameters) {
				return false;
			}
			// non-short-circuit & so the time taken does not depend on which component differs
			return Arrays.ConstantTimeAreEqual(rho, other.rho) & Arrays.ConstantTimeAreEqual(k, other.k) & Arrays.ConstantTimeAreEqual(tr, other.tr) & Arrays.ConstantTimeAreEqual(s1, other.s1) & Arrays.ConstantTimeAreEqual(s2, other.s2) & Arrays.ConstantTimeAreEqual(t0, other.t0);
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

	public virtual byte[] K {
		get {
			return CloneWithCheck(k);
		}
	}

	/// <remarks>Deprecated. Use <see cref="MLDsaPrivateKeyParameters.GetEncoded"/> instead.</remarks>
	public virtual byte[] GetPrivateKey() {
		return GetEncoded();
	}

	public virtual byte[] PublicKeyEncoded {
		get {
			return CloneWithCheck(MLDsaPublicKeyParameters.GetEncoded(rho, t1));
		}
	}

	public virtual byte[] GetSeed() {
		return CloneWithCheck(seed);
	}

	public virtual MLDsaPublicKeyParameters PublicKey {
		get {
			if (this.t1 == null) {
				return null;
			}
			return new MLDsaPublicKeyParameters(Parameters, rho, t1);
		}
	}

	public virtual byte[] Rho {
		get {
			return CloneWithCheck(rho);
		}
	}

	public virtual byte[] S1 {
		get {
			return CloneWithCheck(s1);
		}
	}

	public virtual byte[] S2 {
		get {
			return CloneWithCheck(s2);
		}
	}

	public virtual byte[] T0 {
		get {
			return CloneWithCheck(t0);
		}
	}

	public virtual byte[] T1 {
		get {
			return CloneWithCheck(t1);
		}
	}

	public virtual byte[] Tr {
		get {
			return CloneWithCheck(tr);
		}
	}

	/// <summary>
	/// Zeroize the secret key material held by this object. Objects derived from this one, for example
	/// through <see cref="MLDsaPrivateKeyParameters.WithPreferredFormat"/>, hold their own copies and are not affected.
	/// </summary>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				Arrays.Clear(rho);
				Arrays.Clear(k);
				Arrays.Clear(tr);
				Arrays.Clear(s1);
				Arrays.Clear(s2);
				Arrays.Clear(t0);
				Arrays.Clear(t1);
				Arrays.Clear(seed);
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private static void CheckLength(byte[] value, int expectedLength, string name) {
		if (value == null) {
			throw new System.ArgumentNullException(null, "'" + name + "' cannot be null");
		}
		if (value.Length != expectedLength) {
			throw new System.ArgumentException("'" + name + "' has invalid length");
		}
	}

	private byte[] CloneWithCheck(byte[] fieldValue) {
		byte[] rv = Arrays.Clone(fieldValue);
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
		return rv;
	}
}
