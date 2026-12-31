namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using HashUtilities = Org.BouncyCastle.Bcpg.HashUtilities;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using OnePassSignaturePacket = Org.BouncyCastle.Bcpg.OnePassSignaturePacket;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;

/// <summary>A one pass signature object.</summary>
public partial class PgpOnePassSignature : PgpDefaultSignatureGenerator {
	private OnePassSignaturePacket sigPack;

	private IPgpContentVerifier verifier;

	private IPgpContentVerifier legacyTextVerifier;

	private static OnePassSignaturePacket Cast(Packet packet) {
		if (!(packet is OnePassSignaturePacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		return (OnePassSignaturePacket)packet;
	}

	public PgpOnePassSignature(BcpgInputStream pIn) : this(Cast(pIn.ReadPacket())) {
	}

	internal PgpOnePassSignature(OnePassSignaturePacket sigPack) : base(sigPack.GetVersion() == OnePassSignaturePacket.Version3 ? SignaturePacket.Version4 : sigPack.GetVersion()) {
		// v3 OPSs are typically used with v4 sigs
		this.sigPack = sigPack;
		this.sigType = sigPack.SignatureType;
	}

	/// <summary>Initialise the signature object for verification.</summary>
	/// <param name="verifierBuilderProvider">provider for a content verifier builder for the signature type of interest.</param>
	/// <param name="pubKey">the public key to use for verification</param>
	/// <exception cref="PgpException">if there's an issue with creating the verifier.</exception>
	public virtual void Init(IPgpContentVerifierBuilderProvider verifierBuilderProvider, PgpPublicKey pubKey) {
		if (PublicKeyUtils.IsPQCAlgorithm(((int)sigPack.KeyAlgorithm)) && Version != SignaturePacket.Version6) {
			// RFC 9980 sec. 5.3.1 and 6.2.1: the PQ(/T) signature algorithms MUST be used only with v6 signatures
			throw new PgpException("public key algorithm " + ((int)sigPack.KeyAlgorithm) + " MUST only be used with version 6 signatures (RFC 9980), not version " + Version);
		}
		IPgpContentVerifierBuilder verifierBuilder = verifierBuilderProvider.Get(((int)sigPack.KeyAlgorithm), ((int)sigPack.HashAlgorithm));
		verifier = verifierBuilder.Build(pubKey);
		ResetTextState();
		legacyTextVerifier = null;
		sigOut = verifier.OutputStream;
		CheckSaltSize();
		UpdateWithSalt(sigOut);
		if (sigType == PgpSignature.CanonicalTextDocument && PgpDefaultSignatureGenerator.IsLegacyTextFormAllowed) {
			// a second hash over the pre-1.87 form, consulted only if the data held a bare CR
			// and the signature does not verify over the current form (github #2553).
			legacyTextVerifier = verifierBuilder.Build(pubKey);
			legacyTextSigOut = legacyTextVerifier.OutputStream;
			UpdateWithSalt(legacyTextSigOut);
		}
	}

	private void CheckSaltSize() {
		if (Version != SignaturePacket.Version6) {
			return;
		}
		int expectedSaltSize = HashUtilities.GetV6SignatureSaltSizeInBytes((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)HashAlgorithm)));
		if (expectedSaltSize != Salt.Length) {
			throw new PgpException("RFC9580 defines the salt size for " + PgpUtil.GetDigestName(((int)HashAlgorithm)) + " as " + expectedSaltSize + " octets, but signature has " + Salt.Length + " octets.");
		}
	}

	private void UpdateWithSalt(OutputStream @out) {
		if (version == SignaturePacket.Version6) {
			try {
				@out.Write(Salt);
			}
			catch (System.IO.IOException e) {
				throw new PgpException("Cannot salt the signature.", e);
			}
		}
	}

	/// <summary>Verify the calculated signature against the passed in PGPSignature.</summary>
	/// <returns>boolean</returns>
	/// <exception cref="PgpException"></exception>
	public virtual bool Verify(PgpSignature pgpSig) {
		CompareSalt(pgpSig);
		byte[] trailer = pgpSig.SignatureTrailer;
		try {
			sigOut.Write(trailer);
			sigOut.Close();
		}
		catch (System.IO.IOException e) {
			throw new PgpException("unable to add trailer: " + e.Message, e);
		}
		if (verifier.Verify(pgpSig.Signature)) {
			return true;
		}
		return VerifyLegacyTextForm(legacyTextVerifier, trailer, pgpSig.Signature);
	}

	private void CompareSalt(PgpSignature signature) {
		if (version != SignaturePacket.Version6) {
			return;
		}
		if (!Arrays.ConstantTimeAreEqual(Salt, signature.GetSalt())) {
			throw new PgpException("Salt in OnePassSignaturePacket does not match salt in SignaturePacket.");
		}
	}

	/// <summary>Return the packet version.</summary>
	/// <value>packet version</value>
	public virtual int Version {
		get {
			return sigPack.GetVersion();
		}
	}

	/// <summary>
	/// Return the key-ID of the issuer signing key.
	/// For <see cref="OnePassSignaturePacket.Version6"/> packets, the key-ID is derived from the fingerprint.
	/// </summary>
	/// <returns>key-ID</returns>
	public virtual long KeyId {
		get {
			return sigPack.KeyId;
		}
	}

	/// <summary>
	/// Return the issuer key fingerprint.
	/// Only for <see cref="OnePassSignaturePacket.Version6"/> packets.
	/// </summary>
	/// <value>fingerprint</value>
	public virtual byte[] Fingerprint {
		get {
			return sigPack.Fingerprint;
		}
	}

	/// <summary>Return a <see cref="KeyIdentifier"/> identifying this <see cref="PgpOnePassSignature"/>.</summary>
	/// <value>key identifier</value>
	public virtual KeyIdentifier KeyIdentifier {
		get {
			return new KeyIdentifier(Fingerprint, KeyId);
		}
	}

	/// <summary>
	/// Return the salt used in the corresponding signature.
	/// Only for <see cref="OnePassSignaturePacket.Version6"/> packets.
	/// </summary>
	/// <value>salt</value>
	public virtual byte[] Salt {
		get {
			return sigPack.GetSalt();
		}
	}

	public virtual int SignatureType {
		get {
			return sigPack.SignatureType;
		}
	}

	public virtual global::Org.BouncyCastle.Bcpg.HashAlgorithmTag HashAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)sigPack.HashAlgorithm));
		}
	}

	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag KeyAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)sigPack.KeyAlgorithm));
		}
	}

	/// <summary>
	/// Return true, if the signature contains any signatures that follow.
	/// A bracketing OPS is followed by additional OPS packets and is calculated over all the data between itself
	/// and its corresponding signature (it is an attestation for contained signatures).
	/// </summary>
	/// <value>true if containing, false otherwise</value>
	public virtual bool IsContaining {
		get {
			return sigPack.IsContaining;
		}
	}

	public virtual byte[] Encoded {
		get {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			this.Encode(bOut);
			return bOut.ToByteArray();
		}
	}

	public virtual void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		BcpgOutputStream.Wrap(outStream_).WritePacket(sigPack);
	}
}
