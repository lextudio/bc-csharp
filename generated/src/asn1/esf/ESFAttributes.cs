namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;

public partial interface IEsfAttributes {
	public static readonly DerObjectIdentifier SigPolicyId = IPkcsObjectIdentifiers.IdAAEtsSigPolicyID;

	public static readonly DerObjectIdentifier CommitmentType = IPkcsObjectIdentifiers.IdAAEtsCommitmentType;

	public static readonly DerObjectIdentifier SignerLocation = IPkcsObjectIdentifiers.IdAAEtsSignerLocation;

	public static readonly DerObjectIdentifier SignerAttr = IPkcsObjectIdentifiers.IdAAEtsSignerAttr;

	public static readonly DerObjectIdentifier OtherSigCert = IPkcsObjectIdentifiers.IdAAEtsOtherSigCert;

	public static readonly DerObjectIdentifier ContentTimestamp = IPkcsObjectIdentifiers.IdAAEtsContentTimestamp;

	public static readonly DerObjectIdentifier CertificateRefs = IPkcsObjectIdentifiers.IdAAEtsCertificateRefs;

	public static readonly DerObjectIdentifier RevocationRefs = IPkcsObjectIdentifiers.IdAAEtsRevocationRefs;

	public static readonly DerObjectIdentifier CertValues = IPkcsObjectIdentifiers.IdAAEtsCertValues;

	public static readonly DerObjectIdentifier RevocationValues = IPkcsObjectIdentifiers.IdAAEtsRevocationValues;

	public static readonly DerObjectIdentifier EscTimeStamp = IPkcsObjectIdentifiers.IdAAEtsEscTimeStamp;

	public static readonly DerObjectIdentifier CertCrlTimestamp = IPkcsObjectIdentifiers.IdAAEtsCertCrlTimestamp;

	public static readonly DerObjectIdentifier ArchiveTimestamp = IPkcsObjectIdentifiers.IdAAEtsArchiveTimestamp;

	public static readonly DerObjectIdentifier ArchiveTimestampV2 = IPkcsObjectIdentifiers.IdAA.Branch("48");
}
