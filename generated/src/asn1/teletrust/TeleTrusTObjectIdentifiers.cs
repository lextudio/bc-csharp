namespace Org.BouncyCastle.Asn1.TeleTrust;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>Object identifiers based on the TeleTrust branch.</summary>
/// <remarks>
/// <code>
/// TeleTrusT:
///   { iso(1) identifier-organization(3) teleTrust(36) algorithm(3)
/// </code>
/// </remarks>
public partial interface ITeleTrusTObjectIdentifiers {
	/// <summary>1.3.36.3</summary>
	public static readonly DerObjectIdentifier TeleTrusTAlgorithm = new DerObjectIdentifier("1.3.36.3");

	/// <summary>1.3.36.3.2.1</summary>
	public static readonly DerObjectIdentifier RipeMD160 = ITeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("2.1");

	/// <summary>1.3.36.3.2.2</summary>
	public static readonly DerObjectIdentifier RipeMD128 = ITeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("2.2");

	/// <summary>1.3.36.3.2.3</summary>
	public static readonly DerObjectIdentifier RipeMD256 = ITeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("2.3");

	/// <summary>1.3.36.3.3.1</summary>
	public static readonly DerObjectIdentifier TeleTrusTRsaSignatureAlgorithm = ITeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("3.1");

	/// <summary>1.3.36.3.3.1.2</summary>
	public static readonly DerObjectIdentifier RsaSignatureWithRipeMD160 = ITeleTrusTObjectIdentifiers.TeleTrusTRsaSignatureAlgorithm.Branch("2");

	/// <summary>1.3.36.3.3.1.3</summary>
	public static readonly DerObjectIdentifier RsaSignatureWithRipeMD128 = ITeleTrusTObjectIdentifiers.TeleTrusTRsaSignatureAlgorithm.Branch("3");

	/// <summary>1.3.36.3.3.1.4</summary>
	public static readonly DerObjectIdentifier RsaSignatureWithRipeMD256 = ITeleTrusTObjectIdentifiers.TeleTrusTRsaSignatureAlgorithm.Branch("4");

	/// <summary>1.3.36.3.3.2</summary>
	public static readonly DerObjectIdentifier ECSign = ITeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("3.2");

	/// <summary>1.3.36.3.3.2,1</summary>
	public static readonly DerObjectIdentifier ECSignWithSha1 = ITeleTrusTObjectIdentifiers.ECSign.Branch("1");

	/// <summary>1.3.36.3.3.2.2</summary>
	public static readonly DerObjectIdentifier ECSignWithRipeMD160 = ITeleTrusTObjectIdentifiers.ECSign.Branch("2");

	/// <summary>1.3.36.3.3.2.8</summary>
	public static readonly DerObjectIdentifier EccBrainpool = ITeleTrusTObjectIdentifiers.TeleTrusTAlgorithm.Branch("3.2.8");

	/// <summary>1.3.36.3.3.2.8.1</summary>
	public static readonly DerObjectIdentifier EllipticCurve = ITeleTrusTObjectIdentifiers.EccBrainpool.Branch("1");

	/// <summary>1.3.36.3.3.2.8.1.1</summary>
	public static readonly DerObjectIdentifier VersionOne = ITeleTrusTObjectIdentifiers.EllipticCurve.Branch("1");

	/// <summary>1.3.36.3.3.2.8.1.1.1</summary>
	public static readonly DerObjectIdentifier BrainpoolP160R1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("1");

	/// <summary>1.3.36.3.3.2.8.1.1.2</summary>
	public static readonly DerObjectIdentifier BrainpoolP160T1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("2");

	/// <summary>1.3.36.3.3.2.8.1.1.3</summary>
	public static readonly DerObjectIdentifier BrainpoolP192R1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("3");

	/// <summary>1.3.36.3.3.2.8.1.1.4</summary>
	public static readonly DerObjectIdentifier BrainpoolP192T1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("4");

	/// <summary>1.3.36.3.3.2.8.1.1.5</summary>
	public static readonly DerObjectIdentifier BrainpoolP224R1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("5");

	/// <summary>1.3.36.3.3.2.8.1.1.6</summary>
	public static readonly DerObjectIdentifier BrainpoolP224T1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("6");

	/// <summary>1.3.36.3.3.2.8.1.1.7</summary>
	public static readonly DerObjectIdentifier BrainpoolP256R1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("7");

	/// <summary>1.3.36.3.3.2.8.1.1.8</summary>
	public static readonly DerObjectIdentifier BrainpoolP256T1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("8");

	/// <summary>1.3.36.3.3.2.8.1.1.9</summary>
	public static readonly DerObjectIdentifier BrainpoolP320R1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("9");

	/// <summary>1.3.36.3.3.2.8.1.1.10</summary>
	public static readonly DerObjectIdentifier BrainpoolP320T1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("10");

	/// <summary>1.3.36.3.3.2.8.1.1.11</summary>
	public static readonly DerObjectIdentifier BrainpoolP384R1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("11");

	/// <summary>1.3.36.3.3.2.8.1.1.12</summary>
	public static readonly DerObjectIdentifier BrainpoolP384T1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("12");

	/// <summary>1.3.36.3.3.2.8.1.1.13</summary>
	public static readonly DerObjectIdentifier BrainpoolP512R1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("13");

	/// <summary>1.3.36.3.3.2.8.1.1.14</summary>
	public static readonly DerObjectIdentifier BrainpoolP512T1 = ITeleTrusTObjectIdentifiers.VersionOne.Branch("14");
}
