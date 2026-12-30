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

/*
 * A one pass signature object.
 */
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

	/*
	 * Initialise the signature object for verification.
	 *
	 * @param verifierBuilderProvider provider for a content verifier builder for the signature type of interest.
	 * @param pubKey                  the public key to use for verification
	 * @throws PGPException if there's an issue with creating the verifier.
	 */
	public virtual void Init(IPgpContentVerifierBuilderProvider verifierBuilderProvider, PgpPublicKey pubKey) {
		if (PublicKeyUtils.IsPQCAlgorithm(((int)sigPack.KeyAlgorithm)) && GetVersion() != SignaturePacket.Version6) {
			// RFC 9980 sec. 5.3.1 and 6.2.1: the PQ(/T) signature algorithms MUST be used only with v6 signatures
			throw new PgpException("public key algorithm " + ((int)sigPack.KeyAlgorithm) + " MUST only be used with version 6 signatures (RFC 9980), not version " + GetVersion());
		}
		IPgpContentVerifierBuilder verifierBuilder = verifierBuilderProvider.Get(((int)sigPack.KeyAlgorithm), ((int)sigPack.HashAlgorithm));
		verifier = verifierBuilder.Build(pubKey);
		ResetTextState();
		legacyTextVerifier = null;
		sigOut = verifier.GetOutputStream();
		CheckSaltSize();
		UpdateWithSalt(sigOut);
		if (sigType == PgpSignature.CanonicalTextDocument && PgpDefaultSignatureGenerator.IsLegacyTextFormAllowed()) {
			// a second hash over the pre-1.87 form, consulted only if the data held a bare CR
			// and the signature does not verify over the current form (github #2553).
			legacyTextVerifier = verifierBuilder.Build(pubKey);
			legacyTextSigOut = legacyTextVerifier.GetOutputStream();
			UpdateWithSalt(legacyTextSigOut);
		}
	}

	private void CheckSaltSize() {
		if (GetVersion() != SignaturePacket.Version6) {
			return;
		}
		int expectedSaltSize = HashUtilities.GetV6SignatureSaltSizeInBytes((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)HashAlgorithm)));
		if (expectedSaltSize != GetSalt().Length) {
			throw new PgpException("RFC9580 defines the salt size for " + PgpUtil.GetDigestName(((int)HashAlgorithm)) + " as " + expectedSaltSize + " octets, but signature has " + GetSalt().Length + " octets.");
		}
	}

	private void UpdateWithSalt(OutputStream @out) {
		if (version == SignaturePacket.Version6) {
			try {
				@out.Write(GetSalt());
			}
			catch (System.IO.IOException e) {
				throw new PgpException("Cannot salt the signature.", e);
			}
		}
	}

	/*
	 * Verify the calculated signature against the passed in PGPSignature.
	 *
	 * @param pgpSig
	 * @return boolean
	 * @throws PGPException
	 */
	public virtual bool Verify(PgpSignature pgpSig) {
		CompareSalt(pgpSig);
		byte[] trailer = pgpSig.GetSignatureTrailer();
		try {
			sigOut.Write(trailer);
			sigOut.Close();
		}
		catch (System.IO.IOException e) {
			throw new PgpException("unable to add trailer: " + e.Message, e);
		}
		if (verifier.Verify(pgpSig.GetSignature())) {
			return true;
		}
		return VerifyLegacyTextForm(legacyTextVerifier, trailer, pgpSig.GetSignature());
	}

	private void CompareSalt(PgpSignature signature) {
		if (version != SignaturePacket.Version6) {
			return;
		}
		if (!Arrays.ConstantTimeAreEqual(GetSalt(), signature.GetSalt())) {
			throw new PgpException("Salt in OnePassSignaturePacket does not match salt in SignaturePacket.");
		}
	}

	/*
	 * Return the packet version.
	 *
	 * @return packet version
	 */
	public virtual int GetVersion() {
		return sigPack.GetVersion();
	}

	/*
	 * Return the key-ID of the issuer signing key.
	 * For {@link OnePassSignaturePacket#VERSION_6} packets, the key-ID is derived from the fingerprint.
	 *
	 * @return key-ID
	 */
	public virtual long KeyId {
		get {
			return sigPack.KeyId;
		}
	}

	/*
	 * Return the issuer key fingerprint.
	 * Only for {@link OnePassSignaturePacket#VERSION_6} packets.
	 * @return fingerprint
	 */
	public virtual byte[] GetFingerprint() {
		return sigPack.GetFingerprint();
	}

	/*
	 * Return a {@link KeyIdentifier} identifying this {@link PGPOnePassSignature}.
	 *
	 * @return key identifier
	 */
	public virtual KeyIdentifier GetKeyIdentifier() {
		return new KeyIdentifier(GetFingerprint(), KeyId);
	}

	/*
	 * Return the salt used in the corresponding signature.
	 * Only for {@link OnePassSignaturePacket#VERSION_6} packets.
	 * @return salt
	 */
	public virtual byte[] GetSalt() {
		return sigPack.GetSalt();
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

	/*
	 * Return true, if the signature contains any signatures that follow.
	 * A bracketing OPS is followed by additional OPS packets and is calculated over all the data between itself
	 * and its corresponding signature (it is an attestation for contained signatures).
	 *
	 * @return true if containing, false otherwise
	 */
	public virtual bool IsContaining() {
		return sigPack.IsContaining();
	}

	public virtual byte[] GetEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		this.Encode(bOut);
		return bOut.ToByteArray();
	}

	public virtual void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		BcpgOutputStream.Wrap(outStream_).WritePacket(sigPack);
	}
}
