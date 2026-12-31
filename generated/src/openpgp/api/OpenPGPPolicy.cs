namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using NotationData = Org.BouncyCastle.Bcpg.Sig.NotationData;
using PgpCompressedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpCompressedData;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureSubpacketVector = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketVector;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using SignatureSubpacketInputStream = Org.BouncyCastle.Bcpg.SignatureSubpacketInputStream;
using StreamOverflowException = Org.BouncyCastle.Utilities.IO.StreamOverflowException;

/// <summary>Policy for OpenPGP algorithms and features.</summary>
public partial interface IOpenPgpPolicy {
	/// <summary>
	/// Return true, if the given <see cref="PgpPublicKey"/> is an acceptable signing key.
	/// Note: Although signing requires a secret key, we perform checks on the public part for consistency.
	/// </summary>
	/// <param name="key">key</param>
	/// <returns>true if acceptable signing key</returns>
	bool IsAcceptableSigningKey(PgpPublicKey key) {
		return IsAcceptablePublicKey(key);
	}

	/// <summary>
	/// Return true, if the given <see cref="PgpPublicKey"/> is an acceptable signature verification key.
	/// Note: The asymmetry between this and <see cref="IOpenPgpPolicy.IsAcceptableSigningKey"/> is useful
	/// to prevent creation of signatures using a legacy key, while still allowing verification of
	/// signatures made using the same key.
	/// </summary>
	/// <param name="key">key</param>
	/// <returns>true if acceptable verification key</returns>
	bool IsAcceptableVerificationKey(PgpPublicKey key) {
		return IsAcceptablePublicKey(key);
	}

	/// <summary>Return true, if the given <see cref="PgpPublicKey"/> is acceptable for encrypting messages.</summary>
	/// <param name="key">key</param>
	/// <returns>true if acceptable encryption key</returns>
	bool IsAcceptableEncryptionKey(PgpPublicKey key) {
		return IsAcceptablePublicKey(key);
	}

	/// <summary>
	/// Return true, if the given <see cref="PgpPublicKey"/> is acceptable for decrypting messages.
	/// Note: Although decryption requires a secret key, we perform checks on the public part for consistency.
	/// The asymmetry between this and <see cref="IOpenPgpPolicy.IsAcceptableEncryptionKey"/> is useful
	/// to prevent creation of new encrypted messages using a legacy key, while still allowing decryption
	/// of existing messages using the same key.
	/// </summary>
	/// <param name="key">key</param>
	/// <returns>true if acceptable decryption key</returns>
	bool IsAcceptableDecryptionKey(PgpPublicKey key) {
		return IsAcceptablePublicKey(key);
	}

	/// <summary>Return true, if the given <see cref="PgpPublicKey"/> is acceptable.</summary>
	/// <param name="key">key</param>
	/// <returns>true if acceptable key</returns>
	bool IsAcceptablePublicKey(PgpPublicKey key) {
		return IsAcceptablePublicKeyStrength(((int)key.Algorithm), key.BitStrength);
	}

	/// <summary>
	/// Return true, if the given <see cref="PgpSignature"/> is acceptable (uses acceptable hash algorithm,
	/// does not contain unknown critical notations or subpackets).
	/// Note: A signature being acceptable does NOT mean that it is correct or valid.
	/// </summary>
	/// <param name="signature">signature</param>
	/// <returns>true if acceptable</returns>
	bool IsAcceptableSignature(PgpSignature signature) {
		return HasAcceptableSignatureHashAlgorithm(signature) && HasNoCriticalUnknownNotations(signature) && HasNoCriticalUnknownSubpackets(signature);
	}

	/// <summary>
	/// Return true, if the given <see cref="PgpSignature"/> was made using an acceptable signature hash algorithm.
	/// </summary>
	/// <param name="signature">signature</param>
	/// <returns>true if hash algorithm is acceptable</returns>
	bool HasAcceptableSignatureHashAlgorithm(PgpSignature signature) {
		switch (signature.SignatureType) {
		case PgpSignature.DefaultCertification:
		case PgpSignature.NoCertification:
		case PgpSignature.CasualCertification:
		case PgpSignature.PositiveCertification:
		case PgpSignature.DirectKey:
		case PgpSignature.SubkeyBinding:
		case PgpSignature.PrimaryKeyBinding:
			return HasAcceptableCertificationSignatureHashAlgorithm(signature);
		case PgpSignature.CertificationRevocation:
		case PgpSignature.KeyRevocation:
		case PgpSignature.SubkeyRevocation:
			return HasAcceptableRevocationSignatureHashAlgorithm(signature);
		case PgpSignature.BinaryDocument:
		case PgpSignature.CanonicalTextDocument:
		default:
			return HasAcceptableDocumentSignatureHashAlgorithm(signature);
		}
	}

	/// <summary>
	/// Return true, if the <see cref="PgpSignature"/> uses an acceptable data/document signature hash algorithm.
	/// </summary>
	/// <param name="signature">data / document signature</param>
	/// <returns>true if hash algorithm is acceptable</returns>
	bool HasAcceptableDocumentSignatureHashAlgorithm(PgpSignature signature) {
		return IsAcceptableDocumentSignatureHashAlgorithm(((int)signature.HashAlgorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime));
	}

	/// <summary>
	/// Return true, if the <see cref="PgpSignature"/> uses an acceptable revocation signature hash algorithm.
	/// </summary>
	/// <param name="signature">revocation signature</param>
	/// <returns>true if hash algorithm is acceptable</returns>
	bool HasAcceptableRevocationSignatureHashAlgorithm(PgpSignature signature) {
		return IsAcceptableRevocationSignatureHashAlgorithm(((int)signature.HashAlgorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime));
	}

	/// <summary>
	/// Return true, if the <see cref="PgpSignature"/> uses an acceptable certification signature hash algorithm.
	/// </summary>
	/// <param name="signature">certification signature</param>
	/// <returns>true if hash algorithm is acceptable</returns>
	bool HasAcceptableCertificationSignatureHashAlgorithm(PgpSignature signature) {
		return IsAcceptableCertificationSignatureHashAlgorithm(((int)signature.HashAlgorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime));
	}

	/// <summary>
	/// Return true, if the hashed subpacket area of the signature does NOT contain unknown critical notations.
	/// </summary>
	/// <param name="signature">signature</param>
	/// <returns>true if signature is free from unknown critical notations</returns>
	bool HasNoCriticalUnknownNotations(PgpSignature signature) {
		PgpSignatureSubpacketVector hashedSubpackets = signature.HashedSubPackets;
		if (hashedSubpackets == null) {
			return true;
		}
		IOpenPgpPolicy.OpenPgpNotationRegistry registry = NotationRegistry;
		NotationData[] notations = hashedSubpackets.NotationDataOccurrences;
		foreach (NotationData notation in notations) {
			if (notation.IsCritical && !registry.IsNotationKnown(notation.NotationName)) {
				return false;
			}
		}
		return true;
	}

	/// <summary>
	/// Return true, if the hashed subpacket area of the signature does NOT contain unknown critical subpackets.
	/// </summary>
	/// <param name="signature">signature</param>
	/// <returns>true if signature is free from unknown critical subpackets</returns>
	bool HasNoCriticalUnknownSubpackets(PgpSignature signature) {
		PgpSignatureSubpacketVector hashedSubpackets = signature.HashedSubPackets;
		if (hashedSubpackets == null) {
			return true;
		}
		foreach (SignatureSubpacket subpacket in hashedSubpackets.ToArray()) {
			if (subpacket.IsCritical && ((object)subpacket).GetType().Equals(typeof(SignatureSubpacket))) {
				if (!IsKnownSignatureSubpacket(subpacket.GetType())) {
					return false;
				}
			}
		}
		return true;
	}

	/// <summary>
	/// Return true, if the given signature subpacket ID is known by the implementation.
	/// Note: This method is only called for subpackets not recognized by
	/// <see cref="SignatureSubpacketInputStream"/>.
	/// </summary>
	/// <param name="signatureSubpacketTag">signature subpacket ID</param>
	/// <returns>true if subpacket tag is known</returns>
	bool IsKnownSignatureSubpacket(int signatureSubpacketTag) {
		// Overwrite this, allowing custom critical signature subpackets
		return false;
	}

	/// <summary>
	/// Return true, if the given hash algorithm is - at signature creation time - an acceptable document signature
	/// hash algorithm.
	/// </summary>
	/// <param name="hashAlgorithmId">hash algorithm ID</param>
	/// <param name="signatureCreationTime">optional signature creation time</param>
	/// <returns>true if hash algorithm is acceptable at creation time</returns>
	bool IsAcceptableDocumentSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime);

	/// <summary>
	/// Return true, if the given hash algorithm is - at signature creation time - an acceptable revocation signature
	/// hash algorithm.
	/// </summary>
	/// <param name="hashAlgorithmId">hash algorithm ID</param>
	/// <param name="signatureCreationTime">optional signature creation time</param>
	/// <returns>true if hash algorithm is acceptable at creation time</returns>
	bool IsAcceptableRevocationSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime);

	/// <summary>
	/// Return true, if the given hash algorithm is - at signature creation time - an acceptable certification signature
	/// hash algorithm.
	/// </summary>
	/// <param name="hashAlgorithmId">hash algorithm ID</param>
	/// <param name="signatureCreationTime">optional signature creation time</param>
	/// <returns>true if hash algorithm is acceptable at creation time</returns>
	bool IsAcceptableCertificationSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime);

	/// <summary>
	/// Return the default certification signature hash algorithm ID.
	/// This is used as fallback, if negotiation of a commonly supported hash algorithm fails.
	/// </summary>
	/// <value>default certification signature hash algorithm ID</value>
	int DefaultCertificationSignatureHashAlgorithm { get; }

	/// <summary>
	/// Return the default document signature hash algorithm ID.
	/// This is used as fallback, if negotiation of a commonly supported hash algorithm fails.
	/// </summary>
	/// <value>default document signature hash algorithm ID</value>
	int DefaultDocumentSignatureHashAlgorithm { get; }

	/// <summary>Return true, if the given symmetric-key algorithm is acceptable.</summary>
	/// <param name="symmetricKeyAlgorithmId">symmetric-key algorithm</param>
	/// <returns>true if symmetric-key algorithm is acceptable</returns>
	bool IsAcceptableSymmetricKeyAlgorithm(int symmetricKeyAlgorithmId);

	/// <summary>
	/// Return the default symmetric-key algorithm, which is used as a fallback if symmetric encryption algorithm
	/// negotiation fails.
	/// </summary>
	/// <value>default symmetric-key algorithm</value>
	int DefaultSymmetricKeyAlgorithm { get; }

	/// <summary>Return true, if the given bitStrength is acceptable for the given public key algorithm ID.</summary>
	/// <param name="publicKeyAlgorithmId">ID of a public key algorithm</param>
	/// <param name="bitStrength">key bit strength</param>
	/// <returns>true if strength is acceptable</returns>
	bool IsAcceptablePublicKeyStrength(int publicKeyAlgorithmId, int bitStrength);

	/// <summary>
	/// Return the maximum number of bytes a compressed data packet may decompress to before
	/// message processing fails, or a negative value for no limit.
	/// </summary>
	/// <value>maximum decompressed size in bytes, or a negative value for no limit</value>
	/// <remarks>
	/// <para>
	/// An OpenPGP compressed data packet carries no decompressed-length field, so a small packet
	/// can expand into an arbitrarily large amount of data (a "decompression bomb"). The nesting
	/// limit (<see cref="OpenPgpMessageInputStream.MAX_RECURSION"/>) bounds how many compression layers
	/// a message may carry but says nothing about how much any one of them may produce, so this
	/// is the bound on the latter. It is applied per compressed data packet, as the bytes are
	/// produced, which is the only point at which decompression can usefully be stopped - a
	/// consumer counting bytes off the returned stream has already paid the cost it is trying to
	/// avoid. Exceeding it surfaces as a
	/// <see cref="StreamOverflowException"/> (an <c>java.io.IOException</c>)
	/// from reading the <see cref="OpenPgpMessageInputStream">message input stream</see>.
	/// </para><para>
	/// This mirrors the <see cref="PgpCompressedData.DataStream"/> /
	/// <see cref="PgpCompressedData.DataStream"/> pair on the
	/// low-level API: the default is unbounded, and bounding it is the caller's decision, because
	/// no one limit suits every application. An application processing untrusted messages whose
	/// plaintext has a known upper bound should set one.
	/// </para>
	/// </remarks>
	long MaximumDecompressedDataSize {
		get {
			return -1;
		}
	}

	/// <summary>
	/// Return the policies <see cref="IOpenPgpPolicy.OpenPgpNotationRegistry"/> containing known notation names.
	/// </summary>
	/// <value>notation registry</value>
	IOpenPgpPolicy.OpenPgpNotationRegistry NotationRegistry { get; }

	/// <summary>
	/// The <see cref="IOpenPgpPolicy.OpenPgpNotationRegistry"/> can be used to register known notations, such that signatures containing
	/// notation instances of the same name, which are marked as critical do not invalidate the signature.
	/// </summary>
	public partial class OpenPgpNotationRegistry {
		internal readonly Set<string> knownNotations = new HashSet<string>();

		public virtual bool IsNotationKnown(string notationName) {
			return knownNotations.Contains(notationName);
		}

		public virtual void AddKnownNotation(string notationName) {
			this.knownNotations.Add(notationName);
		}
	}
}
