namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>Builder for thread-safe verifiers for a range of PGP signature types.</summary>
public partial class PgpSignatureVerifierBuilder {
	private readonly IPgpContentVerifierBuilderProvider verifierBuilderProvider;

	private readonly PgpPublicKey verificationKey;

	/// <summary>Base constructor.</summary>
	/// <param name="verifierBuilderProvider">provider to build verifiers from.</param>
	/// <param name="verificationKey">
	/// the public key which corresponds to the signing key generating the signatures we are looking at.
	/// </param>
	public PgpSignatureVerifierBuilder(IPgpContentVerifierBuilderProvider verifierBuilderProvider, PgpPublicKey verificationKey) {
		this.verifierBuilderProvider = verifierBuilderProvider;
		this.verificationKey = verificationKey;
	}

	/// <summary>Instantiate a signature verifier for a <see cref="PgpSignature.DirectKey"/> signature.</summary>
	/// <param name="certification">the PGP signature containing the certification.</param>
	/// <param name="publicKey">public key subject for the direct key signature.</param>
	/// <returns>a verifier.</returns>
	/// <exception cref="PgpException">if signature type is wrong or there is a problem constructing the verifier.</exception>
	public virtual IPgpSignatureVerifier BuildDirectKeyVerifier(PgpSignature certification, PgpPublicKey publicKey) {
		if (certification.SignatureType != PgpSignature.DirectKey) {
			throw new PgpException("signature is not a direct key signature");
		}
		return DoBuildKeyCertificationVerifier(certification, publicKey);
	}

	/// <summary>Instantiate a signature verifier for a <see cref="PgpSignature.KeyRevocation"/> signature.</summary>
	/// <param name="certification">the PGP signature containing the certification.</param>
	/// <param name="publicKey">public key subject for key revocation signature.</param>
	/// <returns>a verifier.</returns>
	/// <exception cref="PgpException">if signature type is wrong or there is a problem constructing the verifier.</exception>
	public virtual IPgpSignatureVerifier BuildKeyRevocationVerifier(PgpSignature certification, PgpPublicKey publicKey) {
		if (certification.SignatureType != PgpSignature.KeyRevocation) {
			throw new PgpException("signature is not a key revocation signature");
		}
		return DoBuildKeyCertificationVerifier(certification, publicKey);
	}

	/// <summary>
	/// Instantiate a signature verifier for a <see cref="PgpSignature.PrimaryKeyBinding"/> signature.
	/// </summary>
	/// <param name="certification">the PGP signature containing the certification.</param>
	/// <param name="primaryKey">primary key for the primary key binding signature.</param>
	/// <param name="subKey">sub-key  for the primary key binding signature.</param>
	/// <returns>a verifier.</returns>
	/// <exception cref="PgpException">if signature type is wrong or there is a problem constructing the verifier.</exception>
	public virtual IPgpSignatureVerifier BuildPrimaryKeyBindingVerifier(PgpSignature certification, PgpPublicKey primaryKey, PgpPublicKey subKey) {
		if (certification.SignatureType != PgpSignature.PrimaryKeyBinding) {
			throw new PgpException("signature is not a primary key binding signature");
		}
		return DoBuildKeyBindingVerifier(certification, primaryKey, subKey);
	}

	/// <summary>Instantiate a signature verifier for a <see cref="PgpSignature.SubkeyBinding"/> signature.</summary>
	/// <param name="certification">the PGP signature containing the certification.</param>
	/// <param name="primaryKey">primary key for the sub-key  binding signature.</param>
	/// <param name="subKey">sub-key  for the sub-key  binding signature.</param>
	/// <returns>a verifier.</returns>
	/// <exception cref="PgpException">if signature type is wrong or there is a problem constructing the verifier.</exception>
	public virtual IPgpSignatureVerifier BuildSubKeyBindingVerifier(PgpSignature certification, PgpPublicKey primaryKey, PgpPublicKey subKey) {
		if (certification.SignatureType != PgpSignature.SubkeyBinding) {
			throw new PgpException("signature is not a subkey binding signature");
		}
		return DoBuildKeyBindingVerifier(certification, primaryKey, subKey);
	}

	/// <summary>
	/// Instantiate a signature verifier for a <see cref="PgpSignature.SubkeyRevocation"/> signature.
	/// </summary>
	/// <param name="certification">the PGP signature containing the certification.</param>
	/// <param name="primaryKey">primary key for the sub-key key revocation signature.</param>
	/// <param name="subKey">sub-key for the sub-key key revocation signature.</param>
	/// <returns>a verifier.</returns>
	/// <exception cref="PgpException">if signature type is wrong or there is a problem constructing the verifier.</exception>
	public virtual IPgpSignatureVerifier BuildSubKeyRevocationVerifier(PgpSignature certification, PgpPublicKey primaryKey, PgpPublicKey subKey) {
		if (certification.SignatureType != PgpSignature.SubkeyRevocation) {
			throw new PgpException("signature is not a primary key binding signature");
		}
		return DoBuildKeyBindingVerifier(certification, primaryKey, subKey);
	}

	/// <summary>
	/// Return a verifier for a signature as certifying the passed in public key as associated
	/// with the passed in user ID.
	/// </summary>
	/// <param name="userID">the user ID, will be converted to UTF8.</param>
	/// <param name="publicKey">the key to be verified.</param>
	/// <returns>a verifier.</returns>
	/// <exception cref="PgpException">if signature type is wrong or there is a problem constructing the verifier.</exception>
	public virtual IPgpSignatureVerifier BuildCertificationVerifier(PgpSignature certification, string userID, PgpPublicKey publicKey) {
		return BuildCertificationVerifier(certification, Strings.ToUtf8ByteArray(userID), publicKey);
	}

	/// <summary>
	/// Return a verifier for a signature as certifying the passed in public key as associated
	/// with the passed in raw user ID.
	/// </summary>
	/// <param name="rawUserID">raw encoding of the user ID (assumed a UTF8 string, not user attributes)</param>
	/// <param name="publicKey">the key to be verified.</param>
	/// <returns>a verifier.</returns>
	/// <exception cref="PgpException">if signature type is wrong or there is a problem constructing the verifier.</exception>
	public virtual IPgpSignatureVerifier BuildCertificationVerifier(PgpSignature certification, byte[] rawUserID, PgpPublicKey publicKey) {
		int signatureType = certification.SignatureType;
		if (!PgpSignature.IsCertification(signatureType) && PgpSignature.CertificationRevocation != signatureType) {
			throw new PgpException("signature is neither a certification signature nor a certification revocation");
		}
		return DoBuildCertificationVerifier(certification, rawUserID, publicKey);
	}

	/// <summary>
	/// Return a verifier for a signature as certifying the passed in public key as associated
	/// with the passed in user attributes.
	/// </summary>
	/// <param name="userAttributes">user attributes the key was stored under</param>
	/// <param name="publicKey">the key to be verified.</param>
	/// <returns>a verifier.</returns>
	/// <exception cref="PgpException">if signature type is wrong or there is a problem constructing the verifier.</exception>
	public virtual IPgpSignatureVerifier BuildCertificationVerifier(PgpSignature certification, PgpUserAttributeSubpacketVector userAttributes, PgpPublicKey publicKey) {
		int signatureType = certification.SignatureType;
		if (!PgpSignature.IsCertification(signatureType) && PgpSignature.CertificationRevocation != signatureType) {
			throw new PgpException("signature is neither a certification signature nor a certification revocation");
		}
		return DoBuildCertificationVerifier(certification, userAttributes, publicKey);
	}

	internal sealed class IPgpSignatureVerifier_1 : IPgpSignatureVerifier {
		internal IPgpSignatureVerifier_1(PgpSignatureVerifierBuilder outer_, PgpSignature val_localSig, byte[] val_rawUserID, PgpPublicKey val_publicKey) {
			this.outer_ = outer_;
			this.val_localSig = val_localSig;
			this.val_rawUserID = val_rawUserID;
			this.val_publicKey = val_publicKey;
		}

		public int SignatureType {
			get {
				return val_localSig.SignatureType;
			}
		}

		public bool IsVerified {
			get {
				return val_localSig.DoVerifyCertification(val_rawUserID, val_publicKey);
			}
		}

		internal readonly PgpSignature val_localSig;

		internal readonly byte[] val_rawUserID;

		internal readonly PgpPublicKey val_publicKey;

		internal readonly PgpSignatureVerifierBuilder outer_;
	}

	private IPgpSignatureVerifier DoBuildCertificationVerifier(PgpSignature certification, byte[] rawUserID, PgpPublicKey publicKey) {
		PgpSignature localSig = CreateLocalSig(certification);
		return new IPgpSignatureVerifier_1(this, localSig, rawUserID, publicKey);
	}

	private PgpSignature CreateLocalSig(PgpSignature certification) {
		PgpSignature localSig = new PgpSignature(certification);
		localSig.Init(localSig.CreateVerifierProvider(verifierBuilderProvider).Build(verificationKey));
		return localSig;
	}

	internal sealed class IPgpSignatureVerifier_2 : IPgpSignatureVerifier {
		internal IPgpSignatureVerifier_2(PgpSignatureVerifierBuilder outer_, PgpSignature val_localSig, PgpUserAttributeSubpacketVector val_userAttributes, PgpPublicKey val_publicKey) {
			this.outer_ = outer_;
			this.val_localSig = val_localSig;
			this.val_userAttributes = val_userAttributes;
			this.val_publicKey = val_publicKey;
		}

		public int SignatureType {
			get {
				return val_localSig.SignatureType;
			}
		}

		public bool IsVerified {
			get {
				return val_localSig.DoVerifyCertification(val_userAttributes, val_publicKey);
			}
		}

		internal readonly PgpSignature val_localSig;

		internal readonly PgpUserAttributeSubpacketVector val_userAttributes;

		internal readonly PgpPublicKey val_publicKey;

		internal readonly PgpSignatureVerifierBuilder outer_;
	}

	private IPgpSignatureVerifier DoBuildCertificationVerifier(PgpSignature certification, PgpUserAttributeSubpacketVector userAttributes, PgpPublicKey publicKey) {
		PgpSignature localSig = CreateLocalSig(certification);
		return new IPgpSignatureVerifier_2(this, localSig, userAttributes, publicKey);
	}

	internal sealed class IPgpSignatureVerifier_3 : IPgpSignatureVerifier {
		internal IPgpSignatureVerifier_3(PgpSignatureVerifierBuilder outer_, PgpSignature val_localSig, PgpPublicKey val_publicKey) {
			this.outer_ = outer_;
			this.val_localSig = val_localSig;
			this.val_publicKey = val_publicKey;
		}

		public int SignatureType {
			get {
				return val_localSig.SignatureType;
			}
		}

		public bool IsVerified {
			get {
				return val_localSig.DoVerifyCertification(val_publicKey);
			}
		}

		internal readonly PgpSignature val_localSig;

		internal readonly PgpPublicKey val_publicKey;

		internal readonly PgpSignatureVerifierBuilder outer_;
	}

	private IPgpSignatureVerifier DoBuildKeyCertificationVerifier(PgpSignature keyCertification, PgpPublicKey publicKey) {
		PgpSignature localSig = CreateLocalSig(keyCertification);
		return new IPgpSignatureVerifier_3(this, localSig, publicKey);
	}

	internal sealed class IPgpSignatureVerifier_4 : IPgpSignatureVerifier {
		internal IPgpSignatureVerifier_4(PgpSignatureVerifierBuilder outer_, PgpSignature val_localSig, PgpPublicKey val_primaryKey, PgpPublicKey val_subKey) {
			this.outer_ = outer_;
			this.val_localSig = val_localSig;
			this.val_primaryKey = val_primaryKey;
			this.val_subKey = val_subKey;
		}

		public int SignatureType {
			get {
				return val_localSig.SignatureType;
			}
		}

		public bool IsVerified {
			get {
				return val_localSig.DoVerifyCertification(val_primaryKey, val_subKey);
			}
		}

		internal readonly PgpSignature val_localSig;

		internal readonly PgpPublicKey val_primaryKey;

		internal readonly PgpPublicKey val_subKey;

		internal readonly PgpSignatureVerifierBuilder outer_;
	}

	private IPgpSignatureVerifier DoBuildKeyBindingVerifier(PgpSignature certification, PgpPublicKey primaryKey, PgpPublicKey subKey) {
		PgpSignature localSig = CreateLocalSig(certification);
		return new IPgpSignatureVerifier_4(this, localSig, primaryKey, subKey);
	}
}
