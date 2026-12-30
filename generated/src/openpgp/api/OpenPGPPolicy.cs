namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using NotationData = Org.BouncyCastle.Bcpg.Sig.NotationData;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureSubpacketVector = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketVector;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Policy for OpenPGP algorithms and features.
 */
public partial interface IOpenPgpPolicy {
	/*
	 * Return true, if the given {@link PGPPublicKey} is an acceptable signing key.
	 * Note: Although signing requires a secret key, we perform checks on the public part for consistency.
	 *
	 * @param key key
	 * @return true if acceptable signing key
	 */
	bool IsAcceptableSigningKey(PgpPublicKey key) {
		return IsAcceptablePublicKey(key);
	}

	/*
	 * Return true, if the given {@link PGPPublicKey} is an acceptable signature verification key.
	 * Note: The asymmetry between this and {@link #isAcceptableSigningKey(PGPPublicKey)} is useful
	 * to prevent creation of signatures using a legacy key, while still allowing verification of
	 * signatures made using the same key.
	 *
	 * @param key key
	 * @return true if acceptable verification key
	 */
	bool IsAcceptableVerificationKey(PgpPublicKey key) {
		return IsAcceptablePublicKey(key);
	}

	/*
	 * Return true, if the given {@link PGPPublicKey} is acceptable for encrypting messages.
	 *
	 * @param key key
	 * @return true if acceptable encryption key
	 */
	bool IsAcceptableEncryptionKey(PgpPublicKey key) {
		return IsAcceptablePublicKey(key);
	}

	/*
	 * Return true, if the given {@link PGPPublicKey} is acceptable for decrypting messages.
	 * Note: Although decryption requires a secret key, we perform checks on the public part for consistency.
	 * The asymmetry between this and {@link #isAcceptableEncryptionKey(PGPPublicKey)} is useful
	 * to prevent creation of new encrypted messages using a legacy key, while still allowing decryption
	 * of existing messages using the same key.
	 *
	 * @param key key
	 * @return true if acceptable decryption key
	 */
	bool IsAcceptableDecryptionKey(PgpPublicKey key) {
		return IsAcceptablePublicKey(key);
	}

	/*
	 * Return true, if the given {@link PGPPublicKey} is acceptable.
	 *
	 * @param key key
	 * @return true if acceptable key
	 */
	bool IsAcceptablePublicKey(PgpPublicKey key) {
		return IsAcceptablePublicKeyStrength(((int)key.Algorithm), key.BitStrength);
	}

	/*
	 * Return true, if the given {@link PGPSignature} is acceptable (uses acceptable hash algorithm,
	 * does not contain unknown critical notations or subpackets).
	 * Note: A signature being acceptable does NOT mean that it is correct or valid.
	 *
	 * @param signature signature
	 * @return true if acceptable
	 */
	bool IsAcceptableSignature(PgpSignature signature) {
		return HasAcceptableSignatureHashAlgorithm(signature) && HasNoCriticalUnknownNotations(signature) && HasNoCriticalUnknownSubpackets(signature);
	}

	/*
	 * Return true, if the given {@link PGPSignature} was made using an acceptable signature hash algorithm.
	 *
	 * @param signature signature
	 * @return true if hash algorithm is acceptable
	 */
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

	/*
	 * Return true, if the {@link PGPSignature} uses an acceptable data/document signature hash algorithm.
	 *
	 * @param signature data / document signature
	 * @return true if hash algorithm is acceptable
	 */
	bool HasAcceptableDocumentSignatureHashAlgorithm(PgpSignature signature) {
		return IsAcceptableDocumentSignatureHashAlgorithm(((int)signature.HashAlgorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime));
	}

	/*
	 * Return true, if the {@link PGPSignature} uses an acceptable revocation signature hash algorithm.
	 *
	 * @param signature revocation signature
	 * @return true if hash algorithm is acceptable
	 */
	bool HasAcceptableRevocationSignatureHashAlgorithm(PgpSignature signature) {
		return IsAcceptableRevocationSignatureHashAlgorithm(((int)signature.HashAlgorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime));
	}

	/*
	 * Return true, if the {@link PGPSignature} uses an acceptable certification signature hash algorithm.
	 *
	 * @param signature certification signature
	 * @return true if hash algorithm is acceptable
	 */
	bool HasAcceptableCertificationSignatureHashAlgorithm(PgpSignature signature) {
		return IsAcceptableCertificationSignatureHashAlgorithm(((int)signature.HashAlgorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime));
	}

	/*
	 * Return true, if the hashed subpacket area of the signature does NOT contain unknown critical notations.
	 * @param signature signature
	 * @return true if signature is free from unknown critical notations
	 */
	bool HasNoCriticalUnknownNotations(PgpSignature signature) {
		PgpSignatureSubpacketVector hashedSubpackets = signature.GetHashedSubPackets();
		if (hashedSubpackets == null) {
			return true;
		}
		IOpenPgpPolicy.OpenPgpNotationRegistry registry = GetNotationRegistry();
		NotationData[] notations = hashedSubpackets.GetNotationDataOccurrences();
		foreach (NotationData notation in notations) {
			if (notation.IsCritical() && !registry.IsNotationKnown(notation.GetNotationName())) {
				return false;
			}
		}
		return true;
	}

	/*
	 * Return true, if the hashed subpacket area of the signature does NOT contain unknown critical subpackets.
	 * @param signature signature
	 * @return true if signature is free from unknown critical subpackets
	 */
	bool HasNoCriticalUnknownSubpackets(PgpSignature signature) {
		PgpSignatureSubpacketVector hashedSubpackets = signature.GetHashedSubPackets();
		if (hashedSubpackets == null) {
			return true;
		}
		foreach (SignatureSubpacket subpacket in hashedSubpackets.ToArray()) {
			if (subpacket.IsCritical() && ((object)subpacket).GetType().Equals(typeof(SignatureSubpacket))) {
				if (!IsKnownSignatureSubpacket(subpacket.GetType())) {
					return false;
				}
			}
		}
		return true;
	}

	/*
	 * Return true, if the given signature subpacket ID is known by the implementation.
	 * Note: This method is only called for subpackets not recognized by
	 * {@link org.bouncycastle.bcpg.SignatureSubpacketInputStream}.
	 *
	 * @param signatureSubpacketTag signature subpacket ID
	 * @return true if subpacket tag is known
	 */
	bool IsKnownSignatureSubpacket(int signatureSubpacketTag) {
		// Overwrite this, allowing custom critical signature subpackets
		return false;
	}

	/*
	 * Return true, if the given hash algorithm is - at signature creation time - an acceptable document signature
	 * hash algorithm.
	 *
	 * @param hashAlgorithmId hash algorithm ID
	 * @param signatureCreationTime optional signature creation time
	 * @return true if hash algorithm is acceptable at creation time
	 */
	bool IsAcceptableDocumentSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime);

	/*
	 * Return true, if the given hash algorithm is - at signature creation time - an acceptable revocation signature
	 * hash algorithm.
	 *
	 * @param hashAlgorithmId hash algorithm ID
	 * @param signatureCreationTime optional signature creation time
	 * @return true if hash algorithm is acceptable at creation time
	 */
	bool IsAcceptableRevocationSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime);

	/*
	 * Return true, if the given hash algorithm is - at signature creation time - an acceptable certification signature
	 * hash algorithm.
	 *
	 * @param hashAlgorithmId hash algorithm ID
	 * @param signatureCreationTime optional signature creation time
	 * @return true if hash algorithm is acceptable at creation time
	 */
	bool IsAcceptableCertificationSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime);

	/*
	 * Return the default certification signature hash algorithm ID.
	 * This is used as fallback, if negotiation of a commonly supported hash algorithm fails.
	 *
	 * @return default certification signature hash algorithm ID
	 */
	int GetDefaultCertificationSignatureHashAlgorithm();

	/*
	 * Return the default document signature hash algorithm ID.
	 * This is used as fallback, if negotiation of a commonly supported hash algorithm fails.
	 *
	 * @return default document signature hash algorithm ID
	 */
	int GetDefaultDocumentSignatureHashAlgorithm();

	/*
	 * Return true, if the given symmetric-key algorithm is acceptable.
	 *
	 * @param symmetricKeyAlgorithmId symmetric-key algorithm
	 * @return true if symmetric-key algorithm is acceptable
	 */
	bool IsAcceptableSymmetricKeyAlgorithm(int symmetricKeyAlgorithmId);

	/*
	 * Return the default symmetric-key algorithm, which is used as a fallback if symmetric encryption algorithm
	 * negotiation fails.
	 *
	 * @return default symmetric-key algorithm
	 */
	int GetDefaultSymmetricKeyAlgorithm();

	/*
	 * Return true, if the given bitStrength is acceptable for the given public key algorithm ID.
	 *
	 * @param publicKeyAlgorithmId ID of a public key algorithm
	 * @param bitStrength key bit strength
	 * @return true if strength is acceptable
	 */
	bool IsAcceptablePublicKeyStrength(int publicKeyAlgorithmId, int bitStrength);

	/*
	 * Return the maximum number of bytes a compressed data packet may decompress to before
	 * message processing fails, or a negative value for no limit.
	 * <p>
	 * An OpenPGP compressed data packet carries no decompressed-length field, so a small packet
	 * can expand into an arbitrarily large amount of data (a "decompression bomb"). The nesting
	 * limit ({@link OpenPGPMessageInputStream#MAX_RECURSION}) bounds how many compression layers
	 * a message may carry but says nothing about how much any one of them may produce, so this
	 * is the bound on the latter. It is applied per compressed data packet, as the bytes are
	 * produced, which is the only point at which decompression can usefully be stopped - a
	 * consumer counting bytes off the returned stream has already paid the cost it is trying to
	 * avoid. Exceeding it surfaces as a
	 * {@link org.bouncycastle.util.io.StreamOverflowException} (an {@link java.io.IOException})
	 * from reading the {@link OpenPGPMessageInputStream message input stream}.
	 * </p><p>
	 * This mirrors the {@link org.bouncycastle.openpgp.PGPCompressedData#getDataStream()} /
	 * {@link org.bouncycastle.openpgp.PGPCompressedData#getDataStream(long)} pair on the
	 * low-level API: the default is unbounded, and bounding it is the caller's decision, because
	 * no one limit suits every application. An application processing untrusted messages whose
	 * plaintext has a known upper bound should set one.
	 * </p>
	 *
	 * @return maximum decompressed size in bytes, or a negative value for no limit
	 */
	long GetMaximumDecompressedDataSize() {
		return -1;
	}

	/*
	 * Return the policies {@link OpenPGPNotationRegistry} containing known notation names.
	 *
	 * @return notation registry
	 */
	IOpenPgpPolicy.OpenPgpNotationRegistry GetNotationRegistry();

	/*
	 * The {@link OpenPGPNotationRegistry} can be used to register known notations, such that signatures containing
	 * notation instances of the same name, which are marked as critical do not invalidate the signature.
	 */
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
