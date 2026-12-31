namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using Ed448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PublicKeyParameters;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using MLDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;

/// <summary>
/// Lightweight representation of a composite OpenPGP key of RFC 9980: the two independent component keys of
/// an ML-DSA + EdDSA signing key (<see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/>,
/// <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/>) or of an ML-KEM + ECDH encryption key
/// (<see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/>,
/// <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>).
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-1.4.1"/>
/// <remarks>
/// <see cref="BcPgpKeyConverter"/> returns an instance of this class for such keys and expects one when asked to
/// build the OpenPGP key packets, and <see cref="BcPgpKeyPair"/> takes an <see cref="AsymmetricCipherKeyPair"/>
/// whose halves are instances of it. The traditional component is an
/// <see cref="Ed25519PublicKeyParameters"/> / <see cref="Ed448PublicKeyParameters"/>
/// or <see cref="X25519PublicKeyParameters"/> / <see cref="X448PublicKeyParameters"/>
/// (or the private key counterpart); the post-quantum component is an
/// <see cref="MLDsaPublicKeyParameters"/> or <see cref="MLKemPublicKeyParameters"/>
/// (or the private key counterpart).
/// </remarks>
public partial class BcPgpCompositeKeyParameters : AsymmetricKeyParameter {
	private readonly AsymmetricKeyParameter traditionalKey;

	private readonly AsymmetricKeyParameter postQuantumKey;

	/// <summary>Combine the two component keys of a composite key.</summary>
	/// <param name="isPrivate">true if both components are private keys, false if both are public keys</param>
	/// <param name="traditionalKey">the EdDSA or ECDH component</param>
	/// <param name="postQuantumKey">the ML-DSA or ML-KEM component</param>
	public BcPgpCompositeKeyParameters(bool isPrivate, AsymmetricKeyParameter traditionalKey, AsymmetricKeyParameter postQuantumKey) : base(isPrivate) {
		if (traditionalKey == null || postQuantumKey == null) {
			throw new System.ArgumentNullException(null, "both component keys must be supplied");
		}
		if (traditionalKey.IsPrivate != isPrivate || postQuantumKey.IsPrivate != isPrivate) {
			throw new System.ArgumentException("component keys must both be " + (isPrivate ? "private" : "public") + " keys");
		}
		this.traditionalKey = traditionalKey;
		this.postQuantumKey = postQuantumKey;
	}

	/// <summary>Return the traditional (EdDSA or ECDH) component key.</summary>
	/// <value>traditional component</value>
	public virtual AsymmetricKeyParameter TraditionalKey {
		get {
			return traditionalKey;
		}
	}

	/// <summary>Return the post-quantum (ML-DSA or ML-KEM) component key.</summary>
	/// <value>post-quantum component</value>
	public virtual AsymmetricKeyParameter PostQuantumKey {
		get {
			return postQuantumKey;
		}
	}
}
