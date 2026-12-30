namespace Org.BouncyCastle.Asn1.TeleTrust;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * Object identifiers based on the TeleTrust branch.
 * <pre>
 * TeleTrusT:
 *   { iso(1) identifier-organization(3) teleTrust(36) algorithm(3)
 * </pre>
 */
public partial interface TeleTrusTObjectIdentifiers {
	/* 1.3.36.3 */
	public static readonly DerObjectIdentifier TeleTrusTAlgorithm = new DerObjectIdentifier("1.3.36.3");

	/* 1.3.36.3.2.1 */
	public static readonly DerObjectIdentifier RipeMD160 = TeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("2.1");

	/* 1.3.36.3.2.2 */
	public static readonly DerObjectIdentifier RipeMD128 = TeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("2.2");

	/* 1.3.36.3.2.3 */
	public static readonly DerObjectIdentifier RipeMD256 = TeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("2.3");

	/* 1.3.36.3.3.1 */
	public static readonly DerObjectIdentifier TeleTrusTRsaSignatureAlgorithm = TeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("3.1");

	/* 1.3.36.3.3.1.2 */
	public static readonly DerObjectIdentifier RsaSignatureWithRipeMD160 = TeleTrusTObjectIdentifiers.TeleTrusTRsaSignatureAlgorithm.Branch("2");

	/* 1.3.36.3.3.1.3 */
	public static readonly DerObjectIdentifier RsaSignatureWithRipeMD128 = TeleTrusTObjectIdentifiers.TeleTrusTRsaSignatureAlgorithm.Branch("3");

	/* 1.3.36.3.3.1.4 */
	public static readonly DerObjectIdentifier RsaSignatureWithRipeMD256 = TeleTrusTObjectIdentifiers.TeleTrusTRsaSignatureAlgorithm.Branch("4");

	/* 1.3.36.3.3.2 */
	public static readonly DerObjectIdentifier ECSign = TeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("3.2");

	/* 1.3.36.3.3.2,1 */
	public static readonly DerObjectIdentifier ECSignWithSha1 = TeleTrusTObjectIdentifiers.ECSign.Branch("1");

	/* 1.3.36.3.3.2.2 */
	public static readonly DerObjectIdentifier ECSignWithRipeMD160 = TeleTrusTObjectIdentifiers.ECSign.Branch("2");

	/* 1.3.36.3.3.2.8 */
	public static readonly DerObjectIdentifier EccBrainpool = TeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("3.2.8");

	/* 1.3.36.3.3.2.8.1 */
	public static readonly DerObjectIdentifier EllipticCurve = TeleTrusTObjectIdentifiers.EccBrainpool.Branch("1");

	/* 1.3.36.3.3.2.8.1.1 */
	public static readonly DerObjectIdentifier VersionOne = TeleTrusTObjectIdentifiers.EllipticCurve.Branch("1");

	/* 1.3.36.3.3.2.8.1.1.1 */
	public static readonly DerObjectIdentifier BrainpoolP160R1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("1");

	/* 1.3.36.3.3.2.8.1.1.2 */
	public static readonly DerObjectIdentifier BrainpoolP160T1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("2");

	/* 1.3.36.3.3.2.8.1.1.3 */
	public static readonly DerObjectIdentifier BrainpoolP192R1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("3");

	/* 1.3.36.3.3.2.8.1.1.4 */
	public static readonly DerObjectIdentifier BrainpoolP192T1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("4");

	/* 1.3.36.3.3.2.8.1.1.5 */
	public static readonly DerObjectIdentifier BrainpoolP224R1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("5");

	/* 1.3.36.3.3.2.8.1.1.6 */
	public static readonly DerObjectIdentifier BrainpoolP224T1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("6");

	/* 1.3.36.3.3.2.8.1.1.7 */
	public static readonly DerObjectIdentifier BrainpoolP256R1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("7");

	/* 1.3.36.3.3.2.8.1.1.8 */
	public static readonly DerObjectIdentifier BrainpoolP256T1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("8");

	/* 1.3.36.3.3.2.8.1.1.9 */
	public static readonly DerObjectIdentifier BrainpoolP320R1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("9");

	/* 1.3.36.3.3.2.8.1.1.10 */
	public static readonly DerObjectIdentifier BrainpoolP320T1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("10");

	/* 1.3.36.3.3.2.8.1.1.11 */
	public static readonly DerObjectIdentifier BrainpoolP384R1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("11");

	/* 1.3.36.3.3.2.8.1.1.12 */
	public static readonly DerObjectIdentifier BrainpoolP384T1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("12");

	/* 1.3.36.3.3.2.8.1.1.13 */
	public static readonly DerObjectIdentifier BrainpoolP512R1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("13");

	/* 1.3.36.3.3.2.8.1.1.14 */
	public static readonly DerObjectIdentifier BrainpoolP512T1 = TeleTrusTObjectIdentifiers.VersionOne.Branch("14");
}
