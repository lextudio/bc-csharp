namespace Org.BouncyCastle.Asn1.X509.SigI;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// Object Identifiers of SigI specifciation (German Signature Law
/// Interoperability specification).
/// </summary>
public partial interface ISigIObjectIdentifiers {
	/// <summary>OID: 1.3.36.8</summary>
	public static readonly DerObjectIdentifier IdSigI = new DerObjectIdentifier("1.3.36.8");

	/// <summary>
	/// Key purpose IDs for German SigI (Signature Interoperability
	/// Specification)
	/// </summary>
	/// <remarks>OID: 1.3.36.8.2</remarks>
	public static readonly DerObjectIdentifier IdSigIKP = new DerObjectIdentifier("1.3.36.8.2");

	/// <summary>
	/// Certificate policy IDs for German SigI (Signature Interoperability
	/// Specification)
	/// </summary>
	/// <remarks>OID: 1.3.36.8.1</remarks>
	public static readonly DerObjectIdentifier IdSigICP = new DerObjectIdentifier("1.3.36.8.1");

	/// <summary>Other Name IDs for German SigI (Signature Interoperability Specification)</summary>
	/// <remarks>OID: 1.3.36.8.4</remarks>
	public static readonly DerObjectIdentifier IdSigION = new DerObjectIdentifier("1.3.36.8.4");

	/// <summary>To be used for for the generation of directory service certificates.</summary>
	/// <remarks>OID: 1.3.36.8.2.1</remarks>
	public static readonly DerObjectIdentifier IdSigIKPDirectoryService = new DerObjectIdentifier("1.3.36.8.2.1");

	/// <summary>ID for PersonalData</summary>
	/// <remarks>OID: 1.3.36.8.4.1</remarks>
	public static readonly DerObjectIdentifier IdSigIONPersonalData = new DerObjectIdentifier("1.3.36.8.4.1");

	/// <summary>Certificate is conformant to german signature law.</summary>
	/// <remarks>OID: 1.3.36.8.1.1</remarks>
	public static readonly DerObjectIdentifier IdSigICPSigConform = new DerObjectIdentifier("1.3.36.8.1.1");
}
