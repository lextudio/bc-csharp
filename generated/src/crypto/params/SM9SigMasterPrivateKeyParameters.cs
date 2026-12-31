namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;

/// <summary>
/// SM9 signature master private key ks (GM/T 0044.2-2016). Held by the Key
/// Generation Center (KGC); derives the master public key P_pub-s = [ks]P2 and
/// users' signature private keys from their identities.
/// </summary>
public partial class Sm9SigMasterPrivateKeyParameters : AsymmetricKeyParameter, Destroyable, ISm9SigUserKeyParametersGenerator {
	/// <summary>
	/// The signature private-key generation function identifier hid, fixed to 0x01 for the SM9
	/// signature algorithm by GM/T 0080-2020 8.1 and GB/T 41389-2022 6.3.1; GM/T 0044.2-2016
	/// leaves it to the KGC and assigns no value.
	/// </summary>
	public const byte HID = unchecked((byte)(0x01));

	private BigInteger ks;

	private volatile bool destroyed;

	private readonly Sm9SigMasterPublicKeyParameters publicParams;

	public Sm9SigMasterPrivateKeyParameters(BigInteger ks) : base(true) {
		if (ks == null) {
			throw new System.ArgumentNullException(null, "ks cannot be null");
		}
		if (ks.Signum() <= 0 || ks.CompareTo(Sm9Curve.N) >= 0) {
			throw new System.ArgumentException("ks must be in [1, N-1]");
		}
		this.ks = ks;
		this.publicParams = new Sm9SigMasterPublicKeyParameters(Sm9Curve.P2.Multiply(ks));
	}

	public virtual Sm9SigMasterPublicKeyParameters GetPublicKeyParameters() {
		return publicParams;
	}

	/// <summary>The master private key ks as a 32-byte big-endian scalar.</summary>
	public virtual byte[] GetEncoded() {
		return BigIntegers.AsUnsignedByteArray(32, CheckedKs());
	}

	public static Sm9SigMasterPrivateKeyParameters FromEncoded(byte[] enc) {
		Sm9KeyDerivation.CheckScalarEncoding(enc);
		return new Sm9SigMasterPrivateKeyParameters(new BigInteger(1, enc));
	}

	/// <summary>
	/// Rebuild a signature master key and check it against the master public key its KGC
	/// published. A key decoded from its scalar alone always agrees with the public key it
	/// derives from that scalar, so a stale or substituted scalar - still 32 bytes, still in
	/// [1, N-1] - imports as a well-formed key pair that is simply not the KGC's, and every user
	/// key it then issues is a key of that wrong public key, whose signatures verify under it and
	/// under no other; comparing against the published one catches the substitution when the
	/// master key is decoded, rather than when a verifier holding the published key rejects a
	/// signature.
	/// </summary>
	public static Sm9SigMasterPrivateKeyParameters FromEncoded(byte[] enc, Sm9SigMasterPublicKeyParameters publicKey) {
		if (publicKey == null) {
			throw new System.ArgumentNullException(null, "publicKey cannot be null");
		}
		Sm9SigMasterPrivateKeyParameters key = FromEncoded(enc);
		if (!Arrays.AreEqual(key.GetPublicKeyParameters().GetEncoded(), publicKey.GetEncoded())) {
			key.Destroy();
			throw new System.ArgumentException("SM9 master private key does not match its master public key");
		}
		return key;
	}

	/// <summary>
	/// Derive the signature private key for the user identified by <c>identity</c>
	/// (GM/T 0044.2-2016, 5.3): t1 = H1(identity||hid, N) + ks; if t1 = 0 the master
	/// key must be regenerated; otherwise t2 = ks*t1^-1 and ds = [t2]P1.
	/// </summary>
	public virtual Sm9SigPrivateKeyParameters GenerateUserKey(byte[] identity) {
		Sm9SigPrivateKeyParameters.CheckContext(publicParams, identity);
		// t2 = ks * (H1(identity || hid, N) + ks)^-1 mod N, in the constant-time arithmetic the
		// encryption derivation shares
		BigInteger t2 = Sm9KeyDerivation.T2(CheckedKs(), identity, HID, "SM9 signature master key must be regenerated for this identity");
		ECPoint ds = Sm9Curve.MultiplySecure(Sm9Curve.P1, t2).Normalize();
		return new Sm9SigPrivateKeyParameters(ds, publicParams, identity);
	}

	/// <summary>Destroy this object, dropping its reference to the master secret ks.</summary>
	/// <remarks>
	/// As <c>BigInteger</c> is immutable the secret value cannot be zeroized in place;
	/// destruction drops the reference and marks the key destroyed, after which
	/// <see cref="Sm9SigMasterPrivateKeyParameters.GetEncoded"/> and <see cref="Sm9SigMasterPrivateKeyParameters.GenerateUserKey"/> throw
	/// <c>IllegalStateException</c>. The public key parameters remain available.
	/// </remarks>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				ks = null;
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private BigInteger CheckedKs() {
		// the null check catches a destroy() in progress whose flag write is not yet visible;
		// as BigInteger is immutable a non-null snapshot is always the intact pre-destroy value.
		BigInteger value = this.ks;
		if (destroyed || value == null) {
			throw new System.InvalidOperationException("key destroyed");
		}
		return value;
	}
}
