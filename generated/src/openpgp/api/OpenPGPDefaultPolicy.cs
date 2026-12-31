namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PgpCompressedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpCompressedData;
using UtcUtil = Org.BouncyCastle.Bcpg.OpenPgp.Api.Util.UtcUtil;

public partial class OpenPgpDefaultPolicy : IOpenPgpPolicy {
	private readonly Map<int?, Date> documentHashAlgorithmCutoffDates = new HashMap<int?, Date>();

	private readonly Map<int?, Date> certificateHashAlgorithmCutoffDates = new HashMap<int?, Date>();

	private readonly Map<int?, Date> symmetricKeyAlgorithmCutoffDates = new HashMap<int?, Date>();

	private readonly Map<int?, int?> publicKeyMinimalBitStrengths = new HashMap<int?, int?>();

	private int defaultDocumentSignatureHashAlgorithm = IHashAlgorithmTags.Sha512;

	private int defaultCertificationSignatureHashAlgorithm = IHashAlgorithmTags.Sha512;

	private int defaultSymmetricKeyAlgorithm = ISymmetricKeyAlgorithmTags.Aes128;

	private long maximumDecompressedDataSize = -1;

	public OpenPgpDefaultPolicy() {
		/*
		 * Certification Signature Hash Algorithms
		 */
		SetDefaultCertificationSignatureHashAlgorithm(IHashAlgorithmTags.Sha512);
		// SHA-3
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.Sha3_512);
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.Sha3_256);
		// SHA-2
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.Sha512);
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.Sha384);
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.Sha256);
		AcceptCertificationSignatureHashAlgorithm(IHashAlgorithmTags.Sha224);
		// SHA-1
		AcceptCertificationSignatureHashAlgorithmUntil(IHashAlgorithmTags.Sha1, UtcUtil.Parse("2023-02-01 00:00:00 UTC"));
		AcceptCertificationSignatureHashAlgorithmUntil(IHashAlgorithmTags.Ripemd160, UtcUtil.Parse("2023-02-01 00:00:00 UTC"));
		AcceptCertificationSignatureHashAlgorithmUntil(IHashAlgorithmTags.Md5, UtcUtil.Parse("1997-02-01 00:00:00 UTC"));
		/*
		 * Document Signature Hash Algorithms
		 */
		SetDefaultDocumentSignatureHashAlgorithm(IHashAlgorithmTags.Sha512);
		// SHA-3
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.Sha3_512);
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.Sha3_256);
		// SHA-2
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.Sha512);
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.Sha384);
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.Sha256);
		AcceptDocumentSignatureHashAlgorithm(IHashAlgorithmTags.Sha224);
		/*
		 * Symmetric Key Algorithms
		 */
		SetDefaultSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Aes128);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Aes256);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Aes192);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Aes128);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Twofish);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Camellia256);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Camellia192);
		AcceptSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Camellia128);
		/*
		 * Public Key Algorithms and key strengths
		 */
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.RsaGeneral, 2000);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.RsaEncrypt, 2000);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.RsaSign, 2000);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.Ecdsa, 250);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.EddsaLegacy, 250);
		AcceptPublicKeyAlgorithmWithMinimalStrength(IPublicKeyAlgorithmTags.Ecdh, 250);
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
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.Mlkem768X25519);
		AcceptPublicKeyAlgorithm(IPublicKeyAlgorithmTags.Mlkem1024X448);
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

	public virtual int DefaultCertificationSignatureHashAlgorithm {
		get {
			return defaultCertificationSignatureHashAlgorithm;
		}
	}

	public virtual OpenPgpDefaultPolicy SetDefaultCertificationSignatureHashAlgorithm(int hashAlgorithmId) {
		defaultCertificationSignatureHashAlgorithm = hashAlgorithmId;
		return this;
	}

	public virtual int DefaultDocumentSignatureHashAlgorithm {
		get {
			return defaultDocumentSignatureHashAlgorithm;
		}
	}

	public virtual OpenPgpDefaultPolicy SetDefaultDocumentSignatureHashAlgorithm(int hashAlgorithmId) {
		defaultDocumentSignatureHashAlgorithm = hashAlgorithmId;
		return this;
	}

	public virtual bool IsAcceptableSymmetricKeyAlgorithm(int symmetricKeyAlgorithmId) {
		return IsAcceptable(symmetricKeyAlgorithmId, symmetricKeyAlgorithmCutoffDates);
	}

	public virtual int DefaultSymmetricKeyAlgorithm {
		get {
			return defaultSymmetricKeyAlgorithm;
		}
	}

	public virtual OpenPgpDefaultPolicy SetDefaultSymmetricKeyAlgorithm(int symmetricKeyAlgorithmId) {
		defaultSymmetricKeyAlgorithm = symmetricKeyAlgorithmId;
		return this;
	}

	public virtual bool IsAcceptablePublicKeyStrength(int publicKeyAlgorithmId, int bitStrength) {
		return IsAcceptable(publicKeyAlgorithmId, bitStrength, publicKeyMinimalBitStrengths);
	}

	public virtual long MaximumDecompressedDataSize {
		get {
			return maximumDecompressedDataSize;
		}
	}

	/// <summary>
	/// Set the maximum number of bytes a compressed data packet may decompress to. Unbounded by
	/// default, mirroring the low-level
	/// <see cref="PgpCompressedData.DataStream"/>; an application
	/// processing untrusted messages whose plaintext has a known upper bound should set one. A
	/// negative value restores the unbounded behaviour.
	/// </summary>
	/// <param name="maximumDecompressedDataSize">maximum decompressed size in bytes</param>
	/// <returns>this</returns>
	public virtual OpenPgpDefaultPolicy SetMaximumDecompressedDataSize(long maximumDecompressedDataSize) {
		this.maximumDecompressedDataSize = maximumDecompressedDataSize;
		return this;
	}

	public virtual IOpenPgpPolicy.OpenPgpNotationRegistry NotationRegistry {
		get {
			return null;
		}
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
