namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using UtcUtil = Org.BouncyCastle.Bcpg.OpenPgp.Api.Util.UtcUtil;

public partial class OpenPgpDefaultPolicy : IOpenPgpPolicy {
	private readonly Map<int?, Date> documentHashAlgorithmCutoffDates = new HashMap<int?, Date>();

	private readonly Map<int?, Date> certificateHashAlgorithmCutoffDates = new HashMap<int?, Date>();

	private readonly Map<int?, Date> symmetricKeyAlgorithmCutoffDates = new HashMap<int?, Date>();

	private readonly Map<int?, int?> publicKeyMinimalBitStrengths = new HashMap<int?, int?>();

	private int defaultDocumentSignatureHashAlgorithm = IHashAlgorithmTags.SHA512;

	private int defaultCertificationSignatureHashAlgorithm = IHashAlgorithmTags.SHA512;

	private int defaultSymmetricKeyAlgorithm = ISymmetricKeyAlgorithmTags.AES_128;

	private long maximumDecompressedDataSize = -1;

	public OpenPgpDefaultPolicy() {
		/*
		 * Certification Signature Hash Algorithms
		 */
		SetDefaultCertificationSignatureHashAlgorithm(IHashAlgorithmTags.SHA512);
		// SHA-3
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.SHA3_512);
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.SHA3_256);
		// SHA-2
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.SHA512);
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.SHA384);
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.SHA256);
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.SHA224);
		// SHA-1
		AcceptCertificationSignatureHashAlgorithmUntil(IHashAlgorithmTags.SHA1, UtcUtil.Parse("2023-02-01 00:00:00 UTC"));
		AcceptCertificationSignatureHashAlgorithmUntil(IHashAlgorithmTags.RIPEMD160, UtcUtil.Parse("2023-02-01 00:00:00 UTC"));
		AcceptCertificationSignatureHashAlgorithmUntil(IHashAlgorithmTags.MD5, UtcUtil.Parse("1997-02-01 00:00:00 UTC"));
		/*
		 * Document Signature Hash Algorithms
		 */
		SetDefaultDocumentSignatureHashAlgorithm(IHashAlgorithmTags.SHA512);
		// SHA-3
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.SHA3_512);
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.SHA3_256);
		// SHA-2
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.SHA512);
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.SHA384);
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.SHA256);
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.SHA224);
		/*
		 * Symmetric Key Algorithms
		 */
		SetDefaultSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.AES_128);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.AES_256);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.AES_192);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.AES_128);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.TWOFISH);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.CAMELLIA_256);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.CAMELLIA_192);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.CAMELLIA_128);
		/*
		 * Public Key Algorithms and key strengths
		 */
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.RSA_GENERAL, 2000);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.RSA_ENCRYPT, 2000);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.RSA_SIGN, 2000);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.ECDSA, 250);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.EDDSA_LEGACY, 250);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.ECDH, 250);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.X25519);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.X448);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.Ed25519);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.Ed448);
		// RFC 9980 PQ(/T) algorithms
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.MLDSA65_Ed25519);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.MLDSA87_Ed448);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.MLKEM768_X25519);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.MLKEM1024_X448);
	}

	public virtual OpenPgpDefaultPolicy RejectHashAlgorithm(int hashAlgorithmId) {
		certificateHashAlgorithmCutoffDates.Remove(hashAlgorithmId);
		documentHashAlgorithmCutoffDates.Remove(hashAlgorithmId);
		return this;
	}

	public virtual OpenPgpDefaultPolicy AcceptCertificationSignatureHashAlgorithm(int hashAlgorithmId) {
		return AcceptCertificationSignatureHashAlgorithmUntil(hashAlgorithmId, null);
	}

	public virtual OpenPgpDefaultPolicy AcceptCertificationSignatureHashAlgorithmUntil(int hashAlgorithmId, Date until) {
		certificateHashAlgorithmCutoffDates.Put(hashAlgorithmId, until);
		return this;
	}

	public virtual OpenPgpDefaultPolicy AcceptDocumentSignatureHashAlgorithm(int hashAlgorithmId) {
		return AcceptDocumentSignatureHashAlgorithmUntil(hashAlgorithmId, null);
	}

	public virtual OpenPgpDefaultPolicy AcceptDocumentSignatureHashAlgorithmUntil(int hashAlgorithmId, Date until) {
		documentHashAlgorithmCutoffDates.Put(hashAlgorithmId, until);
		return this;
	}

	public virtual OpenPgpDefaultPolicy RejectSymmetricKeyAlgorithm(int symmetricKeyAlgorithmId) {
		symmetricKeyAlgorithmCutoffDates.Remove(symmetricKeyAlgorithmId);
		return this;
	}

	public virtual OpenPgpDefaultPolicy AcceptSymmetricKeyAlgorithm(int symmetricKeyAlgorithmId) {
		return AcceptSymmetricKeyAlgorithmUntil(symmetricKeyAlgorithmId, null);
	}

	public virtual OpenPgpDefaultPolicy AcceptSymmetricKeyAlgorithmUntil(int symmetricKeyAlgorithmId, Date until) {
		symmetricKeyAlgorithmCutoffDates.Put(symmetricKeyAlgorithmId, until);
		return this;
	}

	public virtual OpenPgpDefaultPolicy RejectPublicKeyAlgorithm(int publicKeyAlgorithmId) {
		publicKeyMinimalBitStrengths.Remove(publicKeyAlgorithmId);
		return this;
	}

	public virtual OpenPgpDefaultPolicy AcceptPublicKeyAlgorithm(int publicKeyAlgorithmId) {
		publicKeyMinimalBitStrengths.Put(publicKeyAlgorithmId, null);
		return this;
	}

	public virtual OpenPgpDefaultPolicy AcceptPublicKeyAlgorithmWithMinimalStrength(int publicKeyAlgorithmId, int minBitStrength) {
		publicKeyMinimalBitStrengths.Put(publicKeyAlgorithmId, minBitStrength);
		return this;
	}

	public virtual bool IsAcceptableDocumentSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime) {
		return IsAcceptable(hashAlgorithmId, signatureCreationTime, documentHashAlgorithmCutoffDates);
	}

	public virtual bool IsAcceptableRevocationSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime) {
		return IsAcceptable(hashAlgorithmId, signatureCreationTime, certificateHashAlgorithmCutoffDates);
	}

	public virtual bool IsAcceptableCertificationSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime) {
		return IsAcceptable(hashAlgorithmId, signatureCreationTime, certificateHashAlgorithmCutoffDates);
	}

	public virtual int GetDefaultCertificationSignatureHashAlgorithm() {
		return defaultCertificationSignatureHashAlgorithm;
	}

	public virtual OpenPgpDefaultPolicy SetDefaultCertificationSignatureHashAlgorithm(int hashAlgorithmId) {
		defaultCertificationSignatureHashAlgorithm = hashAlgorithmId;
		return this;
	}

	public virtual int GetDefaultDocumentSignatureHashAlgorithm() {
		return defaultDocumentSignatureHashAlgorithm;
	}

	public virtual OpenPgpDefaultPolicy SetDefaultDocumentSignatureHashAlgorithm(int hashAlgorithmId) {
		defaultDocumentSignatureHashAlgorithm = hashAlgorithmId;
		return this;
	}

	public virtual bool IsAcceptableSymmetricKeyAlgorithm(int symmetricKeyAlgorithmId) {
		return IsAcceptable(symmetricKeyAlgorithmId, symmetricKeyAlgorithmCutoffDates);
	}

	public virtual int GetDefaultSymmetricKeyAlgorithm() {
		return defaultSymmetricKeyAlgorithm;
	}

	public virtual OpenPgpDefaultPolicy SetDefaultSymmetricKeyAlgorithm(int symmetricKeyAlgorithmId) {
		defaultSymmetricKeyAlgorithm = symmetricKeyAlgorithmId;
		return this;
	}

	public virtual bool IsAcceptablePublicKeyStrength(int publicKeyAlgorithmId, int bitStrength) {
		return IsAcceptable(publicKeyAlgorithmId, bitStrength, publicKeyMinimalBitStrengths);
	}

	public virtual long GetMaximumDecompressedDataSize() {
		return maximumDecompressedDataSize;
	}

	/*
	 * Set the maximum number of bytes a compressed data packet may decompress to. Unbounded by
	 * default, mirroring the low-level
	 * {@link org.bouncycastle.openpgp.PGPCompressedData#getDataStream()}; an application
	 * processing untrusted messages whose plaintext has a known upper bound should set one. A
	 * negative value restores the unbounded behaviour.
	 *
	 * @param maximumDecompressedDataSize maximum decompressed size in bytes
	 * @return this
	 */
	public virtual OpenPgpDefaultPolicy SetMaximumDecompressedDataSize(long maximumDecompressedDataSize) {
		this.maximumDecompressedDataSize = maximumDecompressedDataSize;
		return this;
	}

	public virtual IOpenPgpPolicy.OpenPgpNotationRegistry GetNotationRegistry() {
		return null;
	}

	private bool IsAcceptable(int algorithmId, Date usageDate, Map<int?, Date> cutoffTable) {
		if (!cutoffTable.ContainsKey(algorithmId)) {
			// algorithm is not listed in the map at all
			return false;
		}
		Date cutoffDate = cutoffTable.Get(algorithmId);
		if (cutoffDate == null) {
			// no cutoff date given -> algorithm is acceptable indefinitely
			return true;
		}
		return usageDate.Before(cutoffDate);
	}

	private bool IsAcceptable(int algorithmId, Map<int?, Date> cutoffTable) {
		return cutoffTable.ContainsKey(algorithmId);
	}

	private bool IsAcceptable(int algorithmId, int bitStrength, Map<int?, int?> minBitStrengths) {
		if (!minBitStrengths.ContainsKey(algorithmId)) {
			// algorithm is not listed in the map at all
			return false;
		}
		int? minBitStrength = minBitStrengths.Get(algorithmId);
		if (minBitStrength == null) {
			// no minimal bit strength defined -> accept all strengths
			return true;
		}
		return bitStrength >= minBitStrength.Value;
	}
}
